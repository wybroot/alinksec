package com.alinksec.bootstrap;

import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.rest.AlertsController;
import com.alinksec.gateway.rest.AuthController;
import com.alinksec.gateway.rest.EvidenceController;
import com.alinksec.gateway.rest.HostsController;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.gateway.rest.LoginAttemptLimiter;
import com.alinksec.gateway.rest.NotifyChannelController;
import com.alinksec.gateway.rest.ProtectController;
import com.alinksec.gateway.rest.ReportController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.gateway.rest.UpgradeController;
import com.alinksec.gateway.rest.UsersController;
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
import com.alinksec.service.notify.NotifyChannelService;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.FileWatchService;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.protect.ProcessActionCommandGuard;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.protect.ProtectionStatusService;
import com.alinksec.service.protect.WindowsLoginService;
import com.alinksec.service.query.AlertQueryService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.report.ComplianceReportService;
import com.alinksec.service.upgrade.UpgradeService;
import com.alinksec.service.user.UserService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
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
    final List<Long> upgradePackageIds = new ArrayList<>();
    final List<CommandService> commandServices = new ArrayList<>();

    @BeforeEach
    void setup() {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("audit-reliability.db"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("transaction_mode", "IMMEDIATE");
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
        auditService.setTransactionManager(txManager);
    }

    @AfterEach
    void cleanup() {
        for (CommandService svc : commandServices) {
            svc.close();
        }
        if (jdbc != null) {
            for (Long pkgId : upgradePackageIds) {
                jdbc.update("DELETE FROM t_agent_upgrade_package WHERE id = ?", pkgId);
            }
            for (String evId : evidenceIds) {
                jdbc.update("DELETE FROM t_evidence_request WHERE id = ?", evId);
            }
            for (String agentId : agents) {
                jdbc.update("DELETE FROM t_audit_log WHERE target_id = ?", agentId);
                jdbc.update("DELETE FROM t_command WHERE agent_id = ?", agentId);
                jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
            }
            for (Long uid : userIds) {
                jdbc.update("DELETE FROM t_user_session WHERE user_id = ?", uid);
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
        CommandService svc = new CommandService(
                new CommandRepository(jdbc, dialect),
                sender,
                mock(AgentDownloadTokenService.class),
                props,
                List.of(),
                txManager);
        commandServices.add(svc);
        return svc;
    }

    @SuppressWarnings("unchecked")
    private <T> T transactional(T target) {
        var factory = new ProxyFactory(target);
        factory.setProxyTargetClass(true);
        factory.addAdvice(new TransactionInterceptor(txManager, new AnnotationTransactionAttributeSource()));
        return (T) factory.getProxy();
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
        hostsController.setAuditService(auditService);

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
        verify(sender, timeout(3000).atLeastOnce()).send(eq(agentId), any());
    }

    @Test
    void criticalAuditFailureRollsBackDbMutationsAndPreventsLiveCommandDeliveryInNormalAndClusterModes() throws Exception {
        for (boolean deferredDelivery : List.of(false, true)) {
            assertCriticalRollbackForDeliveryMode(deferredDelivery);
        }
    }

    private void assertCriticalRollbackForDeliveryMode(boolean deferredDelivery) throws Exception {
        long uid = createAdminUser();

        JdbcTemplate failingSql = spy(jdbc);
        doAnswer(inv -> {
            throw new IllegalStateException("simulated read-only audit sink");
        }).when(failingSql).update(contains("INSERT INTO t_audit_log"), any(Object[].class));

        AuditService failingAudit = new AuditService(failingSql);
        failingAudit.setTransactionManager(txManager);

        CommandSender sender = mock(CommandSender.class);
        when(sender.deferredDelivery()).thenReturn(deferredDelivery);
        when(sender.send(anyString(), any())).thenReturn(true);
        CommandService cmdService = transactional(newCommandService(sender));
        PolicyStoreService policyStore = new PolicyStoreService(jdbc, cmdService);
        ReflectionTestUtils.setField(policyStore, "transactionManager", txManager);
        policyStore.init();

        String agentId = createOnlineAgent();
        jdbc.update("UPDATE t_agent SET arch = 'amd64', upgrade_contract = 1 WHERE agent_id = ?", agentId);

        ProtectRuleService ruleService = new ProtectRuleService(jdbc, cmdService, policyStore);
        ProtectController protectController = new ProtectController(
                jdbc, ruleService, mock(WindowsLoginService.class), mock(FileWatchService.class),
                mock(EngineStatusService.class), mock(ProtectionStatusService.class));
        protectController.setAuditService(failingAudit);

        HostQueryService hostQuery = mock(HostQueryService.class);
        when(hostQuery.detail(agentId)).thenReturn(Map.of("agent_id", agentId));
        EnrollTokenService enrollTokens = new EnrollTokenService(jdbc, dialect);
        HostsController hostsController = new HostsController(hostQuery, cmdService, ruleService, enrollTokens);
        hostsController.setAuditService(failingAudit);

        NotifyChannelService notifyChannels = new NotifyChannelService(jdbc);
        NotifyChannelController notifyController = new NotifyChannelController(notifyChannels);
        notifyController.setAuditService(failingAudit);

        AlinkSecProperties upgradeProps = new AlinkSecProperties();
        Path upgradeDir = root.resolve("upgrades-" + deferredDelivery);
        upgradeProps.getUpgrade().setStorageDir(upgradeDir.toString());
        AgentDownloadTokenService downloadTokens = mock(AgentDownloadTokenService.class);
        when(downloadTokens.issue(anyString(), anyString(), anyString())).thenReturn("dl-token");
        UpgradeService upgradeService = new UpgradeService(jdbc, cmdService, upgradeProps, downloadTokens);
        UpgradeController upgradeController = new UpgradeController(upgradeService, downloadTokens);
        upgradeController.setAuditService(failingAudit);

        String pkgVersion = "9.9.9-" + (deferredDelivery ? "cluster" : "normal");
        String existingPkgVersion = "9.9.8-" + (deferredDelivery ? "cluster" : "normal");
        String existingPkgKey = existingPkgVersion + "-linux-amd64.bin";
        Long existingPkgId = jdbc.queryForObject("""
                INSERT INTO t_agent_upgrade_package (version, platform, package_key, sha256, size, uploaded_by)
                VALUES (?, 'linux-amd64', ?, ?, 4, ?) RETURNING id
                """, Long.class, existingPkgVersion, existingPkgKey, "b".repeat(64), uid);
        assertNotNull(existingPkgId);
        upgradePackageIds.add(existingPkgId);

        MockMvc mvc = MockMvcBuilders
                .standaloneSetup(protectController, hostsController, notifyController, upgradeController)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(failingAudit))
                .build();

        // 1. PUT /api/protect/rules/PR-0010 rolls back rule + policy_state + policy_sync command.
        Map<String, Object> beforeRule = jdbc.queryForMap(
                "SELECT enabled, version FROM t_protect_rule WHERE rule_id = 'PR-0010'");
        boolean nextEnabled = !DatabaseDialect.readBoolean(beforeRule.get("enabled"));
        long beforePolicyVersion = jdbc.queryForObject(
                "SELECT version FROM t_policy_state WHERE id = 1", Long.class);
        mvc.perform(put("/api/protect/rules/PR-0010")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"enabled\":" + nextEnabled + "}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        Map<String, Object> afterRule = jdbc.queryForMap(
                "SELECT enabled, version FROM t_protect_rule WHERE rule_id = 'PR-0010'");
        assertEquals(DatabaseDialect.readBoolean(beforeRule.get("enabled")),
                DatabaseDialect.readBoolean(afterRule.get("enabled")));
        assertEquals(((Number) beforeRule.get("version")).longValue(),
                ((Number) afterRule.get("version")).longValue());
        assertEquals(beforePolicyVersion,
                jdbc.queryForObject("SELECT version FROM t_policy_state WHERE id = 1", Long.class));
        assertEquals(0, countCommands(agentId));
        assertEquals(1L, ((Number) failingAudit.health().get("criticalWriteFailures")).longValue());
        verify(sender, never()).send(anyString(), any());

        // 2. POST /api/protect/actions rolls back t_command and never calls sender.send.
        mvc.perform(post("/api/protect/actions")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"agentId\":\"" + agentId + "\",\"action\":\"isolate\",\"reason\":\"rollback\"}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, countCommands(agentId));
        assertEquals(2L, ((Number) failingAudit.health().get("criticalWriteFailures")).longValue());

        // 3. POST /api/hosts/{id}/isolate, unisolate, uninstall-token roll back t_command.
        mvc.perform(post("/api/hosts/" + agentId + "/isolate")
                        .requestAttr("uid", uid).requestAttr("username", "admin"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        mvc.perform(post("/api/hosts/" + agentId + "/unisolate")
                        .requestAttr("uid", uid).requestAttr("username", "admin"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        mvc.perform(post("/api/hosts/" + agentId + "/uninstall-token")
                        .requestAttr("uid", uid).requestAttr("username", "admin"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, countCommands(agentId));

        // 4. POST /api/hosts/enroll-token rolls back t_enroll_token.
        mvc.perform(post("/api/hosts/enroll-token")
                        .param("maxUses", "5").param("validDays", "3")
                        .requestAttr("uid", uid).requestAttr("username", "admin"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_enroll_token WHERE created_by = ?", Integer.class, uid));

        // 5. POST /api/notify/channels rolls back t_notify_channel.
        String channelName = "audit-fail-" + UUID.randomUUID().toString().substring(0, 8);
        mvc.perform(post("/api/notify/channels")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"name\":\"" + channelName + "\",\"webhookUrl\":\"https://example.test/hook\",\"minSeverity\":3,\"enabled\":true}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_notify_channel WHERE name = ?", Integer.class, channelName));

        // 6. POST /api/upgrade/packages rolls back DB row AND removes uploaded binary; dispatch rolls back commands.
        byte[] elf = new byte[64];
        java.nio.ByteBuffer.wrap(elf).putInt(0x7f454c46).put((byte)2).put((byte)1).put(18,(byte)62);
        MockMultipartFile pkgFile = new MockMultipartFile(
                "file", "agent.bin", "application/octet-stream", elf);
        mvc.perform(multipart("/api/upgrade/packages")
                        .file(pkgFile)
                        .param("version", pkgVersion)
                        .param("platform", "linux-amd64")
                        .requestAttr("uid", uid).requestAttr("username", "admin"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_agent_upgrade_package WHERE version = ?", Integer.class, pkgVersion));
        assertFalse(Files.exists(upgradeDir.resolve(pkgVersion + "-linux-amd64.bin")));

        mvc.perform(post("/api/upgrade/dispatch")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"packageId\":" + existingPkgId + ",\"agentIds\":[\"" + agentId + "\"]}"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value(10000));
        assertEquals(0, countCommands(agentId));

        Thread.sleep(100);
        verify(sender, never()).send(anyString(), any());
        cmdService.close();
    }

    private int countCommands(String agentId) {
        Integer count = jdbc.queryForObject(
                "SELECT count(*) FROM t_command WHERE agent_id = ?", Integer.class, agentId);
        return count == null ? 0 : count;
    }

    @Test
    void userAccountMutationPreservesSavepointExceptionWhenAuditFails() throws Exception {
        long adminId = createAdminUser();
        String targetUsername = "bkl035-user-" + UUID.randomUUID().toString().substring(0, 8);
        String oldPassword = "OldPassword!1234";
        String newPassword = "NewPassword!5678";
        jdbc.update("""
                INSERT INTO t_user (username, password_hash, real_name, role_id, status)
                VALUES (?, ?, 'Target User', 2, 1)
                """, targetUsername, new BCryptPasswordEncoder().encode(oldPassword));
        Long targetId = jdbc.queryForObject("SELECT id FROM t_user WHERE username = ?", Long.class, targetUsername);
        assertNotNull(targetId);
        userIds.add(targetId);
        jdbc.update("""
                INSERT INTO t_user_session (session_id, user_id, auth_version, role_name, expires_at)
                VALUES (?, ?, 0, 'operator', ?)
                """, "sess-" + targetUsername, targetId, System.currentTimeMillis() / 1000 + 3600);

        JdbcTemplate failingSql = spy(jdbc);
        doAnswer(inv -> jdbc.update("INSERT INTO t_audit_log(method, path, status) VALUES (NULL, ?, 200)", targetUsername))
                .when(failingSql).update(contains("INSERT INTO t_audit_log"), any(Object[].class));

        AuditService failingAudit = new AuditService(failingSql);
        failingAudit.setTransactionManager(txManager);
        UserService rawUsers = new UserService(failingSql, txManager);
        rawUsers.setAuditService(failingAudit);
        UserService users = transactional(rawUsers);

        UsersController usersController = new UsersController(users);
        AuthController authController = new AuthController(users, mock(JwtSecretHolder.class), new LoginAttemptLimiter());

        MockMvc mvc = MockMvcBuilders
                .standaloneSetup(usersController, authController)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(failingAudit))
                .build();

        // Password change still commits and revokes sessions despite audit table insert failure.
        mvc.perform(post("/api/auth/password")
                        .requestAttr("uid", targetId).requestAttr("username", targetUsername)
                        .contentType("application/json")
                        .content("{\"oldPassword\":\"" + oldPassword + "\",\"password\":\"" + newPassword + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0));

        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_user_session WHERE user_id = ?", Integer.class, targetId));
        assertTrue(new BCryptPasswordEncoder().matches(newPassword,
                jdbc.queryForObject("SELECT password_hash FROM t_user WHERE id = ?", String.class, targetId)));

        // Disabling account via UsersController still commits despite audit insert failure.
        long authVersion = jdbc.queryForObject("SELECT auth_version FROM t_user WHERE id = ?", Long.class, targetId);
        mvc.perform(put("/api/users/" + targetId)
                        .requestAttr("uid", adminId).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"role\":\"operator\",\"status\":\"0\",\"version\":\"" + authVersion + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0));

        assertEquals(0, jdbc.queryForObject("SELECT status FROM t_user WHERE id = ?", Integer.class, targetId));
        assertTrue(((Number) failingAudit.health().get("criticalWriteFailures")).longValue() >= 2L);
        assertEquals(0, jdbc.queryForObject(
                "SELECT count(*) FROM t_audit_log WHERE detail_summary LIKE ? OR detail_summary LIKE ?",
                Integer.class, "%" + oldPassword + "%", "%" + newPassword + "%"));
    }

    @Test
    void policyRuleSyncBatchBidirectionalTraceAndManualIpBlockAuditAndGuard() throws Exception {
        long uid = createAdminUser();
        String agent1 = createOnlineAgent();
        String agent2 = createOnlineAgent();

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

        MockMvc mvc = MockMvcBuilders
                .standaloneSetup(protectController)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        // 1. Two consecutive rule updates produce distinct policy versions, distinct batch IDs,
        //    and bidirectional audit <-> policy_sync batch/command links across both online hosts.
        String upd1 = mvc.perform(put("/api/protect/rules/PR-0010")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.batchId").isNotEmpty())
                .andExpect(jsonPath("$.data.policyVersion").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        var d1 = com.alinksec.common.util.JsonUtils.read(upd1).path("data");
        String batch1 = d1.path("batchId").asText();
        String version1 = d1.path("policyVersion").asText();
        assertTrue(d1.path("dispatchedCount").asInt() >= 2);

        String upd2 = mvc.perform(put("/api/protect/rules/PR-0010")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"enabled\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.batchId").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        var d2 = com.alinksec.common.util.JsonUtils.read(upd2).path("data");
        String batch2 = d2.path("batchId").asText();
        String version2 = d2.path("policyVersion").asText();
        assertNotEquals(batch1, batch2);
        assertNotEquals(version1, version2);

        // Wait for async batch delivery worker to mark commands sent before querying.
        verify(sender, timeout(5000).atLeast(4)).send(anyString(), any());

        // Forward lookup by batchId returns audit record + commands for both agents in batch1 only.
        String traceByBatch1 = mvc.perform(get("/api/protect/policy-syncs").param("batchId", batch1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.batchId").value(batch1))
                .andExpect(jsonPath("$.data.policyVersion").value(version1))
                .andExpect(jsonPath("$.data.audit.action").value("protect_rule_update"))
                .andExpect(jsonPath("$.data.audit.target_id").value("PR-0010"))
                .andExpect(jsonPath("$.data.audit.command_id").value(batch1))
                .andReturn().getResponse().getContentAsString();
        var cmds1 = com.alinksec.common.util.JsonUtils.read(traceByBatch1).path("data").path("commands");
        Set<String> batch1Agents = new HashSet<>();
        for (var c : cmds1) {
            assertEquals(batch1, c.path("batch_id").asText());
            assertEquals(uid, c.path("issued_by").asLong());
            batch1Agents.add(c.path("agent_id").asText());
        }
        assertTrue(batch1Agents.contains(agent1));
        assertTrue(batch1Agents.contains(agent2));

        // Reverse lookup by any single command ID in batch2 resolves batch2, its audit row, and sibling commands.
        String singleCmdBatch2 = jdbc.queryForObject(
                "SELECT cmd_id FROM t_command WHERE batch_id = ? AND agent_id = ? AND type = 'policy_sync'",
                String.class, batch2, agent1);
        assertNotNull(singleCmdBatch2);
        String traceByCmd2 = mvc.perform(get("/api/protect/policy-syncs").param("cmdId", singleCmdBatch2))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.batchId").value(batch2))
                .andExpect(jsonPath("$.data.policyVersion").value(version2))
                .andExpect(jsonPath("$.data.audit.command_id").value(batch2))
                .andReturn().getResponse().getContentAsString();
        var cmds2 = com.alinksec.common.util.JsonUtils.read(traceByCmd2).path("data").path("commands");
        Set<String> batch2Agents = new HashSet<>();
        for (var c : cmds2) {
            assertEquals(batch2, c.path("batch_id").asText());
            batch2Agents.add(c.path("agent_id").asText());
        }
        assertTrue(batch2Agents.contains(agent1));
        assertTrue(batch2Agents.contains(agent2));

        // 2. Manual IP block and unblock audit binding, target/duration validation, and action listing.
        String blockRes = mvc.perform(post("/api/protect/actions")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"agentId\":\"" + agent1 + "\",\"action\":\"block_ip\",\"target\":\"203.0.113.55\",\"durationSec\":600,\"reason\":\"BKL-026\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.cmdId").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        String blockCmdId = com.alinksec.common.util.JsonUtils.read(blockRes).path("data").path("cmdId").asText();
        assertEquals(uid, jdbc.queryForObject("SELECT issued_by FROM t_command WHERE cmd_id = ?", Long.class, blockCmdId));
        Map<String, Object> blockAudit = auditService.query(uid, null, "protect_action", true, true, blockCmdId, agent1, 1, 10);
        assertEquals(1L, ((Number) blockAudit.get("total")).longValue());

        String unblockRes = mvc.perform(post("/api/protect/actions")
                        .requestAttr("uid", uid).requestAttr("username", "admin")
                        .contentType("application/json")
                        .content("{\"agentId\":\"" + agent1 + "\",\"action\":\"unblock_ip\",\"target\":\"203.0.113.55\",\"reason\":\"BKL-026-release\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.cmdId").isNotEmpty())
                .andReturn().getResponse().getContentAsString();
        String unblockCmdId = com.alinksec.common.util.JsonUtils.read(unblockRes).path("data").path("cmdId").asText();
        assertEquals(uid, jdbc.queryForObject("SELECT issued_by FROM t_command WHERE cmd_id = ?", Long.class, unblockCmdId));

        String actionsRes = mvc.perform(get("/api/protect/actions").param("agentId", agent1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andReturn().getResponse().getContentAsString();
        var actionList = com.alinksec.common.util.JsonUtils.read(actionsRes).path("data");
        boolean foundBlock = false;
        boolean foundUnblock = false;
        for (var row : actionList) {
            if (blockCmdId.equals(row.path("cmd_id").asText())) {
                assertEquals("BLOCK_IP", row.path("action").asText());
                assertEquals("203.0.113.55", row.path("target").asText());
                assertEquals(600, row.path("duration_sec").asInt());
                foundBlock = true;
            } else if (unblockCmdId.equals(row.path("cmd_id").asText())) {
                assertEquals("UNBLOCK_IP", row.path("action").asText());
                assertEquals("203.0.113.55", row.path("target").asText());
                foundUnblock = true;
            }
        }
        assertTrue(foundBlock && foundUnblock);

        // Unsafe IPs and invalid durations are rejected without inserting t_command.
        int beforeInvalid = countCommands(agent1);
        for (String bad : List.of(
                "{\"agentId\":\"" + agent1 + "\",\"action\":\"block_ip\",\"target\":\"127.0.0.1\",\"durationSec\":600}",
                "{\"agentId\":\"" + agent1 + "\",\"action\":\"block_ip\",\"target\":\"203.0.113.0/24\",\"durationSec\":600}",
                "{\"agentId\":\"" + agent1 + "\",\"action\":\"block_ip\",\"target\":\"example.com\",\"durationSec\":600}",
                "{\"agentId\":\"" + agent1 + "\",\"action\":\"block_ip\",\"target\":\"203.0.113.55\",\"durationSec\":10}")) {
            mvc.perform(post("/api/protect/actions")
                            .requestAttr("uid", uid).requestAttr("username", "admin")
                            .contentType("application/json")
                            .content(bad))
                    .andExpect(status().isBadRequest());
        }
        assertEquals(beforeInvalid, countCommands(agent1));

        // 3. ProcessActionCommandGuard stops expired or disabled-host manual IP block commands.
        ProcessActionCommandGuard guard = new ProcessActionCommandGuard(jdbc);
        var expiredBlock = com.alinksec.proto.Command.newBuilder()
                .setCmdId("cmd-expired-ip")
                .setProtectAction(com.alinksec.proto.CmdProtectAction.newBuilder()
                        .setAction(com.alinksec.proto.CmdProtectAction.Action.BLOCK_IP)
                        .setTarget("203.0.113.55")
                        .setDurationSec(600)
                        .setDispatchDeadlineUnixMs(System.currentTimeMillis() - 1_000))
                .build();
        assertThrows(IllegalArgumentException.class, () -> guard.prepareDelivery(agent1, expiredBlock));

        jdbc.update("UPDATE t_agent SET status = 4 WHERE agent_id = ?", agent2);
        var activeBlock = com.alinksec.proto.Command.newBuilder()
                .setCmdId("cmd-disabled-host-ip")
                .setProtectAction(com.alinksec.proto.CmdProtectAction.newBuilder()
                        .setAction(com.alinksec.proto.CmdProtectAction.Action.BLOCK_IP)
                        .setTarget("203.0.113.55")
                        .setDurationSec(600)
                        .setDispatchDeadlineUnixMs(System.currentTimeMillis() + 60_000))
                .build();
        assertThrows(IllegalArgumentException.class, () -> guard.prepareDelivery(agent2, activeBlock));
    }
}
