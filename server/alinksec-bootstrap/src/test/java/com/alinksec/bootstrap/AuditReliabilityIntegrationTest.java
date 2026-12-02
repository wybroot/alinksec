package com.alinksec.bootstrap;

import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.rest.AlertsController;
import com.alinksec.gateway.rest.EvidenceController;
import com.alinksec.gateway.rest.HostsController;
import com.alinksec.gateway.rest.ProtectController;
import com.alinksec.gateway.rest.ReportController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandSender;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.enroll.EnrollTokenService;
import com.alinksec.service.evidence.EvidenceService;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.FileWatchService;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.protect.ProtectionStatusService;
import com.alinksec.service.protect.WindowsLoginService;
import com.alinksec.service.query.AlertQueryService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.report.ComplianceReportService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Dual-database integration tests for BKL-035 critical audit reliability, failure observability, and command operator binding. */
class AuditReliabilityIntegrationTest {

    @TempDir
    Path root;
    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager txManager;
    DatabaseDialect dialect;
    AuditService auditService;

    final List<String> agents = new ArrayList<>();
    final List<Long> userIds = new ArrayList<>();
    final List<String> evidenceIds = new ArrayList<>();

    @BeforeEach
    void setup() {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("audit-reliability.db"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("foreign_keys", true);
            cfg.addDataSourceProperty("busy_timeout", 10000);
        }
        cfg.setMaximumPoolSize(2);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);
        var props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }
        jdbc = new JdbcTemplate(pool);
        txManager = new DataSourceTransactionManager(pool);
        dialect = new DatabaseDialect(props);
        auditService = new AuditService(jdbc);
    }

    @AfterEach
    void cleanup() {
        if (jdbc != null) {
            for (String evId : evidenceIds) {
                jdbc.update("DELETE FROM t_evidence_request WHERE id = ?", evId);
            }
            for (String agentId : agents) {
                jdbc.update("DELETE FROM t_audit_log WHERE target_id = ?", agentId);
                jdbc.update("DELETE FROM t_command WHERE agent_id = ?", agentId);
                jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
            }
            for (Long uid : userIds) {
                jdbc.update("DELETE FROM t_audit_log WHERE uid = ?", uid);
                jdbc.update("DELETE FROM t_user WHERE id = ?", uid);
            }
        }
        if (pool != null) {
            pool.close();
        }
    }

    private long createAdminUser() {
        String username = "bkl035-admin-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("""
                INSERT INTO t_user (username, password_hash, real_name, role_id, status)
                VALUES (?, 'fixture-hash', 'BKL035 Admin', 1, 1)
                """, username);
        Long uid = jdbc.queryForObject("SELECT id FROM t_user WHERE username = ?", Long.class, username);
        assertNotNull(uid);
        userIds.add(uid);
        return uid;
    }

    private String createOnlineAgent() {
        String agentId = "bkl035-agent-" + UUID.randomUUID().toString().substring(0, 8);
        agents.add(agentId);
        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, protect_enabled)
                VALUES (?, ?, '192.0.2.88', 1, 1, TRUE)
                """, agentId, "host-" + agentId);
        return agentId;
    }

    private String seedReadyEvidence(long uid, String agentId) throws Exception {
        String id = UUID.randomUUID().toString();
        evidenceIds.add(id);
        byte[] content = "diagnostic-sample".getBytes(StandardCharsets.UTF_8);
        String sha256 = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        long now = System.currentTimeMillis();
        jdbc.update("""
                INSERT INTO t_evidence_request (
                    id, agent_id, kind, reason, actor, state, created_at, deadline, expires_at,
                    collected_at, received_at, content_b64, content_sha256, size_bytes, download_count
                ) VALUES (?, ?, 'diagnostic', 'BKL-035 check', ?, 'ready', ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """, id, agentId, uid, now, now + 600_000, now + 3_600_000,
                now, now, Base64.getEncoder().encodeToString(content), sha256, content.length);
        return id;
    }

    private CommandService newCommandService(CommandSender sender) {
        var props = new AlinkSecProperties();
        props.getDatabase().setType("postgres".equals(System.getProperty("alinksec.integration.database")) ? "postgres" : "sqlite");
        return new CommandService(
                new CommandRepository(jdbc, dialect),
                sender,
                mock(AgentDownloadTokenService.class),
                props,
                List.of(),
                txManager);
    }

    @Test
    void criticalAuditFailureBlocksCriticalActionAndReportsUnhealthyMetrics() throws Exception {
        long uid = createAdminUser();
        String agentId = createOnlineAgent();
        String evidenceId = seedReadyEvidence(uid, agentId);

        JdbcTemplate failingSql = spy(jdbc);
        doAnswer(inv -> {
            throw new IllegalStateException("simulated read-only audit sink");
        }).when(failingSql).update(contains("INSERT INTO t_audit_log"), any(Object[].class));

        AuditService failingAudit = new AuditService(failingSql);
        AuditPersistenceException ex = assertThrows(AuditPersistenceException.class, () ->
                failingAudit.recordCritical(new AuditEntry(
                        uid, "admin", "POST", "/api/protect/actions", "127.0.0.1", 200, 3,
                        "protect_action", "agent", agentId, "cmd-1", true, 0, true, "action=isolate")));
        assertTrue(ex.getMessage().contains("审计写入失败"));

        Map<String, Object> health = failingAudit.health();
        assertEquals(false, health.get("healthy"));
        assertEquals(1L, ((Number) health.get("writeFailures")).longValue());
        assertEquals(1L, ((Number) health.get("criticalWriteFailures")).longValue());
        assertEquals("protect_action", health.get("lastFailureAction"));
        assertTrue(String.valueOf(health.get("lastFailureReason")).contains("read-only audit sink"));

        // EvidenceService.download writes audit inside the same database transaction,
        // so an audit insert failure must roll back download_count.
        CommandService cmdSvc = newCommandService(mock(CommandSender.class));
        EvidenceService evidenceSvc = new EvidenceService(failingSql, dialect, cmdSvc, txManager);
        evidenceSvc.setAuditService(failingAudit);
        assertThrows(AuditPersistenceException.class, () -> evidenceSvc.download(evidenceId, uid));
        Integer downloadCount = jdbc.queryForObject(
                "SELECT download_count FROM t_evidence_request WHERE id = ?", Integer.class, evidenceId);
        assertEquals(0, downloadCount);
        assertEquals(2L, ((Number) failingAudit.health().get("criticalWriteFailures")).longValue());

        // Report export also fails closed when critical audit fails before bytes return.
        ComplianceReportService reports = mock(ComplianceReportService.class);
        when(reports.preview(any())).thenReturn(Map.of("contract", 1, "dataDigest", "a".repeat(64)));
        ReportController reportController = new ReportController(reports);
        reportController.setAuditService(failingAudit);
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/reports/compliance.json");
        req.setAttribute("uid", uid);
        req.setAttribute("username", "admin");
        assertThrows(AuditPersistenceException.class, () ->
                reportController.live("json", null, null, null, null, null, req));
    }

    @Test
    void operatorCommandBindingBusinessErrorsAndSensitiveReadsAreAuditedWithoutSecrets() throws Exception {
        long uid = createAdminUser();
        String agentId = createOnlineAgent();
        String evidenceId = seedReadyEvidence(uid, agentId);

        // Ensure policy baseline row exists for rule rebuild.
        CommandSender sender = mock(CommandSender.class);
        when(sender.send(anyString(), any())).thenReturn(true);
        CommandService cmdService = newCommandService(sender);
        PolicyStoreService policyStore = new PolicyStoreService(jdbc, cmdService);
        policyStore.init();
        ProtectRuleService ruleService = new ProtectRuleService(jdbc, cmdService, policyStore);
        ProtectController protectController = new ProtectController(
                jdbc, ruleService, mock(WindowsLoginService.class), mock(FileWatchService.class),
                mock(EngineStatusService.class), mock(ProtectionStatusService.class));
        protectController.setAuditService(auditService);

        HostQueryService hostQuery = mock(HostQueryService.class);
        when(hostQuery.detail(agentId)).thenReturn(Map.of("agent_id", agentId));
        HostsController hostsController = new HostsController(
                hostQuery, cmdService, ruleService, mock(EnrollTokenService.class));

        AlertsController alertsController = new AlertsController(new AlertQueryService(jdbc));
        EvidenceService evidenceService = new EvidenceService(jdbc, dialect, cmdService, txManager);
        evidenceService.setAuditService(auditService);
        EvidenceController evidenceController = new EvidenceController(evidenceService);

        MockMvc mvc = MockMvcBuilders
                .standaloneSetup(protectController, hostsController, alertsController, evidenceController)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        // 1. Protect action binds issued_by on t_command and command_id on t_audit_log.
        String actionRes = mvc.perform(post("/api/protect/actions")
                        .requestAttr("uid", uid)
                        .requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"agentId\":\"" + agentId + "\",\"action\":\"isolate\",\"reason\":\"BKL-035\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.cmdId").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        String cmdId = com.alinksec.common.util.JsonUtils.read(actionRes).path("data").path("cmdId").asText();

        Long issuedBy = jdbc.queryForObject(
                "SELECT issued_by FROM t_command WHERE cmd_id = ?", Long.class, cmdId);
        assertEquals(uid, issuedBy);

        Map<String, Object> actionQuery = auditService.query(
                uid, null, "protect_action", true, true, cmdId, agentId, 1, 20);
        assertEquals(1L, ((Number) actionQuery.get("total")).longValue());
        @SuppressWarnings("unchecked")
        Map<String, Object> actionRow = ((List<Map<String, Object>>) actionQuery.get("list")).getFirst();
        assertEquals("agent", actionRow.get("target_type"));
        assertEquals(agentId, actionRow.get("target_id"));
        assertEquals(cmdId, actionRow.get("command_id"));
        assertEquals(true, actionRow.get("business_ok"));
        assertEquals(true, actionRow.get("critical"));
        assertFalse(actionRow.containsKey("body_digest"));

        // 2. Policy rule update binds policy_sync t_command.issued_by = uid and logs protect_rule_update.
        mvc.perform(put("/api/protect/rules/PR-0010")
                        .requestAttr("uid", uid)
                        .requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0));

        List<Long> syncActors = jdbc.queryForList(
                "SELECT issued_by FROM t_command WHERE agent_id = ? AND type = 'policy_sync'",
                Long.class, agentId);
        assertTrue(syncActors.contains(uid));
        assertEquals(1L, ((Number) auditService.query(
                uid, null, "protect_rule_update", true, true, null, "PR-0010", 1, 20).get("total")).longValue());

        // 3. Business rejection returning HTTP 200 ApiResult.error(30001) records business_ok=false & error_code=30001.
        mvc.perform(post("/api/alerts/999999/handle")
                        .requestAttr("uid", uid)
                        .requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"remark\":\"none\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(30001));

        Map<String, Object> alertFailureQuery = auditService.query(
                uid, null, "alert_handle", false, false, null, "999999", 1, 20);
        assertEquals(1L, ((Number) alertFailureQuery.get("total")).longValue());
        @SuppressWarnings("unchecked")
        Map<String, Object> failRow = ((List<Map<String, Object>>) alertFailureQuery.get("list")).getFirst();
        assertEquals(30001, ((Number) failRow.get("error_code")).intValue());
        assertEquals(false, failRow.get("business_ok"));

        // 4. Sensitive evidence download is audited transactionally and increments download_count.
        mvc.perform(get("/api/evidence/" + evidenceId + "/download")
                        .requestAttr("uid", uid)
                        .requestAttr("username", "admin"))
                .andExpect(status().isOk())
                .andExpect(content().string("diagnostic-sample"));
        assertEquals(1, jdbc.queryForObject(
                "SELECT download_count FROM t_evidence_request WHERE id = ?", Integer.class, evidenceId));
        assertEquals(1L, ((Number) auditService.query(
                uid, null, "evidence_download", true, true, null, evidenceId, 1, 20).get("total")).longValue());

        // 5. Uninstall token arming audits command_id without leaking the random token string.
        String tokenRes = mvc.perform(post("/api/hosts/" + agentId + "/uninstall-token")
                        .requestAttr("uid", uid)
                        .requestAttr("username", "admin"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.token").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        String secretToken = com.alinksec.common.util.JsonUtils.read(tokenRes).path("data").path("token").asText();
        Map<String, Object> uninstallQuery = auditService.query(
                uid, null, "uninstall_token_arm", true, true, null, agentId, 1, 20);
        assertEquals(1L, ((Number) uninstallQuery.get("total")).longValue());
        @SuppressWarnings("unchecked")
        Map<String, Object> uninstallRow = ((List<Map<String, Object>>) uninstallQuery.get("list")).getFirst();
        assertNotNull(uninstallRow.get("command_id"));
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_audit_log WHERE uid = ? AND (detail_summary LIKE ? OR body_digest IS NOT NULL)",
                Integer.class, uid, "%" + secretToken + "%"));
    }
}
