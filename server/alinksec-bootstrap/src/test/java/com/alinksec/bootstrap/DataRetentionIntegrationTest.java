package com.alinksec.bootstrap;

import com.alinksec.common.util.JwtUtil;
import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.rest.JwtAuthInterceptor;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.gateway.rest.OpsRetentionController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.service.alert.SecurityEventService;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.cluster.BusinessReadiness;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.metrics.MetricsForwarder;
import com.alinksec.service.notify.NotifyService;
import com.alinksec.service.ops.DataRetentionService;
import com.alinksec.service.ops.OpsHealthProperties;
import com.alinksec.service.ops.PlatformHealthService;
import com.alinksec.service.ops.RetentionProperties;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.user.UserService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.GZIPInputStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Dual-DB (SQLite local + PostgreSQL CI) integration tests for BKL-047:
 * retention lifecycle, archive-before-delete integrity, failure alerting,
 * quota/lag telemetry, referential safety, artifact pruning, and RBAC.
 */
class DataRetentionIntegrationTest {

    @TempDir
    Path root;

    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager txManager;
    DatabaseDialect dialect;
    AlinkSecProperties appProps;
    LibraryProperties libProps;
    RetentionProperties retentionProps;
    BusinessReadiness readiness;

    final List<String> createdAgents = new ArrayList<>();
    final List<String> createdCmdIds = new ArrayList<>();
    final List<String> createdAlertNos = new ArrayList<>();
    final List<Long> createdUsers = new ArrayList<>();
    final List<Long> createdVirusTasks = new ArrayList<>();
    final List<Long> createdUpgradePkgs = new ArrayList<>();
    final List<String> createdTokens = new ArrayList<>();
    final List<String> createdRunIds = new ArrayList<>();
    final List<String> createdAuditActions = new ArrayList<>();

    @BeforeEach
    void setup() throws Exception {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("retention.db"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("transaction_mode", "IMMEDIATE");
            cfg.addDataSourceProperty("busy_timeout", 10000);
            cfg.addDataSourceProperty("foreign_keys", true);
        }
        cfg.setMaximumPoolSize(pg ? 2 : 1);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);

        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }

        jdbc = new JdbcTemplate(pool);
        txManager = new DataSourceTransactionManager(pool);
        appProps = new AlinkSecProperties();
        appProps.getDatabase().setType(pg ? "postgres" : "sqlite");
        appProps.getServer().setCertDir(root.resolve("certs").toString());
        appProps.getSignature().setStorageDir(root.resolve("sig").toString());
        appProps.getPatch().setStorageDir(root.resolve("patch").toString());
        appProps.getUpgrade().setStorageDir(root.resolve("upgrade").toString());
        Files.createDirectories(root.resolve("certs"));
        Files.createDirectories(root.resolve("sig"));
        Files.createDirectories(root.resolve("patch"));
        Files.createDirectories(root.resolve("upgrade"));

        libProps = new LibraryProperties();
        libProps.setWorkDir(root.resolve("libraries").toString());
        Files.createDirectories(root.resolve("libraries"));

        retentionProps = new RetentionProperties();
        retentionProps.setArchiveDir(root.resolve("archives").toString());
        dialect = new DatabaseDialect(appProps);
    }

    @AfterEach
    void cleanup() {
        if (readiness != null) {
            readiness.close();
        }
        if (jdbc != null) {
            jdbc.update("DELETE FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health'");
            jdbc.update("DELETE FROM t_retention_run WHERE started_at_ms = ?", Instant.parse("2026-12-07T12:00:00Z").toEpochMilli());
            for (String act : createdAuditActions) {
                jdbc.update("DELETE FROM t_audit_log WHERE action = ?", act);
            }
            for (String runId : createdRunIds) {
                jdbc.update("DELETE FROM t_retention_run WHERE id = ?", runId);
            }
            for (String tok : createdTokens) {
                jdbc.update("DELETE FROM t_agent_download_token WHERE token = ?", tok);
            }
            for (Long pkgId : createdUpgradePkgs) {
                jdbc.update("DELETE FROM t_agent_upgrade_package WHERE id = ?", pkgId);
            }
            for (Long vTask : createdVirusTasks) {
                jdbc.update("DELETE FROM t_virus_action_evidence WHERE finding_id IN (SELECT id FROM t_virus_finding WHERE task_id = ?)", vTask);
                jdbc.update("DELETE FROM t_virus_task_agent WHERE task_id = ?", vTask);
                jdbc.update("DELETE FROM t_virus_finding WHERE task_id = ?", vTask);
                jdbc.update("DELETE FROM t_virus_scan_task WHERE id = ?", vTask);
            }
            for (String alertNo : createdAlertNos) {
                jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no = ?", alertNo);
                jdbc.update("DELETE FROM t_alert WHERE alert_no = ?", alertNo);
            }
            for (String cmdId : createdCmdIds) {
                jdbc.update("DELETE FROM t_command WHERE cmd_id = ?", cmdId);
            }
            for (String agent : createdAgents) {
                jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agent);
            }
            for (Long uid : createdUsers) {
                jdbc.update("DELETE FROM t_user_session WHERE user_id = ?", uid);
                jdbc.update("DELETE FROM t_audit_log WHERE uid = ?", uid);
                jdbc.update("DELETE FROM t_user WHERE id = ?", uid);
            }
        }
        if (pool != null) {
            pool.close();
        }
    }

    @Test
    void auditAndAlertArchiveBeforeDeleteWritesVerifiedGzipAndPreservesOpenAlerts() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-07T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        String marker = "bkl047-" + UUID.randomUUID().toString().substring(0, 8);
        createdAuditActions.add(marker);
        createdAuditActions.add(marker + "-recent");
        jdbc.update("""
                INSERT INTO t_audit_log (method, path, status, cost_ms, action, target_type, target_id, critical, created_at)
                VALUES ('POST', '/api/hosts/collect', 200, 3, ?, 'host', 'h1', FALSE, ?)
                """, marker, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));
        jdbc.update("""
                INSERT INTO t_audit_log (method, path, status, cost_ms, action, target_type, target_id, critical, created_at)
                VALUES ('POST', '/api/hosts/collect', 200, 3, ?, 'host', 'h2', FALSE, ?)
                """, marker + "-recent", dialect.timestamp(fixedNow.minus(Duration.ofDays(30))));

        String closedAlert = "ALT-CLOSED-" + marker;
        String openAlert = "ALT-OPEN-" + marker;
        createdAlertNos.add(closedAlert);
        createdAlertNos.add(openAlert);
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, rule_id, event_type, severity, title, detail, status, first_time, last_time)
                VALUES (?, 'host-1', 'R1', 'process', 3, 'Old closed', '{}', 2, ?, ?)
                """, closedAlert, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))), dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, rule_id, event_type, severity, title, detail, status, first_time, last_time)
                VALUES (?, 'host-1', 'R1', 'process', 3, 'Old open', '{}', 0, ?, ?)
                """, openAlert, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))), dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));

        // Ensure 180d floor cannot be lowered below 180
        retentionProps.setAuditRetentionDays(10);
        assertEquals(180, retentionProps.getAuditRetentionDays());

        DataRetentionService service = new DataRetentionService(retentionProps, jdbc, dialect, appProps, libProps, txManager, clock);

        // Dry run inspects without deleting or archiving
        Map<String, Object> dryRes = service.run("audit_logs", "manual", true);
        @SuppressWarnings("unchecked")
        Map<String, Object> dryRow = ((List<Map<String, Object>>) dryRes.get("results")).getFirst();
        createdRunIds.add(String.valueOf(dryRow.get("id")));
        assertEquals("dry_run", dryRow.get("status"));
        assertTrue(((Number) dryRow.get("deletedRows")).longValue() >= 1L);
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_audit_log WHERE action = ?", Integer.class, marker));

        // Real archive-before-delete for audit_logs and alerts
        Map<String, Object> auditRun = service.run("audit_logs", "manual", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> auditRow = ((List<Map<String, Object>>) auditRun.get("results")).getFirst();
        createdRunIds.add(String.valueOf(auditRow.get("id")));
        assertEquals("succeeded", auditRow.get("status"));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM t_audit_log WHERE action = ?", Integer.class, marker));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_audit_log WHERE action = ?", Integer.class, marker + "-recent"));

        Path archiveFile = Path.of(String.valueOf(auditRow.get("archivePath")));
        assertTrue(Files.isRegularFile(archiveFile));
        String expectedSha = String.valueOf(auditRow.get("archiveSha256"));
        byte[] gzBytes = Files.readAllBytes(archiveFile);
        String actualSha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(gzBytes));
        assertEquals(expectedSha, actualSha);
        try (var reader = new BufferedReader(new InputStreamReader(new GZIPInputStream(Files.newInputStream(archiveFile)), StandardCharsets.UTF_8))) {
            List<String> lines = reader.lines().toList();
            assertTrue(lines.stream().anyMatch(l -> l.contains(marker)));
        }

        Map<String, Object> alertRun = service.run("alerts", "manual", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> alertRow = ((List<Map<String, Object>>) alertRun.get("results")).getFirst();
        createdRunIds.add(String.valueOf(alertRow.get("id")));
        assertEquals("succeeded", alertRow.get("status"));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM t_alert WHERE alert_no = ?", Integer.class, closedAlert));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_alert WHERE alert_no = ?", Integer.class, openAlert));
    }

    @Test
    void archiveFailureAbortsDeletionAndTriggersRetentionHealthAlert() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-07T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        String marker = "fail-safe-" + UUID.randomUUID().toString().substring(0, 8);
        createdAuditActions.add(marker);
        jdbc.update("""
                INSERT INTO t_audit_log (method, path, status, cost_ms, action, critical, created_at)
                VALUES ('POST', '/api/test', 200, 1, ?, FALSE, ?)
                """, marker, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));

        // Point archiveDir to a regular file so directory creation fails on any OS/privilege level.
        Path blocker = root.resolve("archive-blocker-file");
        Files.writeString(blocker, "not-a-directory");
        retentionProps.setArchiveDir(blocker.toString());

        DataRetentionService service = new DataRetentionService(retentionProps, jdbc, dialect, appProps, libProps, txManager, clock);
        Map<String, Object> res = service.run("audit_logs", "scheduled", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> row = ((List<Map<String, Object>>) res.get("results")).getFirst();
        createdRunIds.add(String.valueOf(row.get("id")));
        assertEquals("failed", row.get("status"));
        assertNotNull(row.get("error"));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_audit_log WHERE action = ?", Integer.class, marker));

        PlatformHealthService health = buildHealthService(service, clock);
        Map<String, Object> snap = health.evaluateAndNotify();
        assertEquals("critical", snap.get("overall"));
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        assertEquals("critical", checks.get("retention").get("status"));
        assertEquals("retention_cleanup_failed", checks.get("retention").get("reason"));
        assertEquals(1, jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_alert WHERE agent_id = 'platform' AND rule_id = 'PLATFORM-HEALTH-RETENTION' AND status IN (0, 1)",
                Integer.class));

        String prom = health.prometheusMetrics();
        assertTrue(prom.contains("alinksec_platform_retention_failures_total 1"));
    }

    @Test
    void referentialGuardsProtectReferencedCommandsTasksAndUpgradeArtifacts() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-07T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        String suffix = UUID.randomUUID().toString().substring(0, 8);
        String agentId = "ret-agent-" + suffix;
        createdAgents.add(agentId);
        jdbc.update("INSERT INTO t_agent (agent_id, hostname, ip, os_type, status) VALUES (?, 'ret-host', '192.0.2.99', 1, 1)", agentId);

        // 1. Referenced command + unreferenced terminal command
        String refCmd = "cmd-ref-" + suffix;
        String freeCmd = "cmd-free-" + suffix;
        createdCmdIds.add(refCmd);
        createdCmdIds.add(freeCmd);
        jdbc.update("INSERT INTO t_command (cmd_id, agent_id, type, payload, status, created_at) VALUES (?, ?, 'virus_scan', '{}', 4, ?)",
                refCmd, agentId, dialect.timestamp(fixedNow.minus(Duration.ofDays(120))));
        jdbc.update("INSERT INTO t_command (cmd_id, agent_id, type, payload, status, created_at) VALUES (?, ?, 'collect_now', '{}', 4, ?)",
                freeCmd, agentId, dialect.timestamp(fixedNow.minus(Duration.ofDays(120))));

        // 2. Referenced virus task (has t_virus_action_evidence) + unreferenced virus task
        long refTaskId = jdbc.queryForObject("""
                INSERT INTO t_virus_scan_task (task_no, name, mode, scope, status, created_at)
                VALUES (?, 'ref-task', 1, '{}', 2, ?) RETURNING id
                """, Long.class, "VS-REF-" + suffix, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));
        createdVirusTasks.add(refTaskId);
        jdbc.update("INSERT INTO t_virus_task_agent (task_id, agent_id, command_id, state) VALUES (?, ?, ?, 'complete')",
                refTaskId, agentId, refCmd);
        long refFindingId = jdbc.queryForObject("""
                INSERT INTO t_virus_finding (task_id, agent_id, path, sha256, name, size, engine, severity, action_taken, status)
                VALUES (?, ?, '/tmp/ref.bin', ?, 'Test.Virus', 10, 'hash', 3, 'quarantine', 1) RETURNING id
                """, Long.class, refTaskId, agentId, "a".repeat(64));
        jdbc.update("""
                INSERT INTO t_virus_action_evidence (id, finding_id, agent_id, command_id, action, state, created_at)
                VALUES (?, ?, ?, ?, 'quarantine', 'done', ?)
                """, UUID.randomUUID().toString(), refFindingId, agentId, refCmd, fixedNow.minus(Duration.ofDays(200)).toString());

        long freeTaskId = jdbc.queryForObject("""
                INSERT INTO t_virus_scan_task (task_no, name, mode, scope, status, created_at)
                VALUES (?, 'free-task', 1, '{}', 2, ?) RETURNING id
                """, Long.class, "VS-FREE-" + suffix, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));
        createdVirusTasks.add(freeTaskId);
        jdbc.update("INSERT INTO t_virus_task_agent (task_id, agent_id, command_id, state) VALUES (?, ?, '', 'complete')",
                freeTaskId, agentId);

        // 3. Artifacts: 1 stale temp file, 2 old upgrade pkgs (1 protected by active download token, 1 deletable) + 1 kept latest
        retentionProps.setRetainUpgradeVersionsPerPlatform(1);
        Path upgradeDir = Path.of(appProps.getUpgrade().getStorageDir());
        Path staleTmp = upgradeDir.resolve("upload-stale-" + suffix + ".pkg");
        Files.writeString(staleTmp, "stale-temp-bytes");
        Files.setLastModifiedTime(staleTmp, FileTime.from(fixedNow.minus(Duration.ofHours(30))));

        String keepKey = "2.0.0-" + suffix + "-linux-amd64.bin";
        String tokenProtectedKey = "1.5.0-" + suffix + "-linux-amd64.bin";
        String oldDeletableKey = "1.0.0-" + suffix + "-linux-amd64.bin";
        for (String key : List.of(keepKey, tokenProtectedKey, oldDeletableKey)) {
            Files.writeString(upgradeDir.resolve(key), "pkg-" + key);
        }
        long idOld = insertUpgradePkg("1.0.0-" + suffix, "linux-amd64", oldDeletableKey, fixedNow.minus(Duration.ofDays(60)));
        long idTok = insertUpgradePkg("1.5.0-" + suffix, "linux-amd64", tokenProtectedKey, fixedNow.minus(Duration.ofDays(30)));
        long idKeep = insertUpgradePkg("2.0.0-" + suffix, "linux-amd64", keepKey, fixedNow.minus(Duration.ofDays(1)));
        createdUpgradePkgs.addAll(List.of(idOld, idTok, idKeep));

        String activeTok = "tok-" + suffix;
        createdTokens.add(activeTok);
        jdbc.update("""
                INSERT INTO t_agent_download_token (token, agent_id, resource_type, resource_key, expire_at)
                VALUES (?, ?, 'agent-upgrade', ?, ?)
                """, activeTok, agentId, tokenProtectedKey, dialect.timestamp(fixedNow.plus(Duration.ofHours(1))));

        DataRetentionService service = new DataRetentionService(retentionProps, jdbc, dialect, appProps, libProps, txManager, clock);

        Map<String, Object> cmdRun = service.run("commands", "manual", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> cmdRow = ((List<Map<String, Object>>) cmdRun.get("results")).getFirst();
        createdRunIds.add(String.valueOf(cmdRow.get("id")));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM t_command WHERE cmd_id = ?", Integer.class, freeCmd));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_command WHERE cmd_id = ?", Integer.class, refCmd));
        assertTrue(((Number) cmdRow.get("skippedReferencedRows")).longValue() >= 1L);

        Map<String, Object> taskRun = service.run("tasks", "manual", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> taskRow = ((List<Map<String, Object>>) taskRun.get("results")).getFirst();
        createdRunIds.add(String.valueOf(taskRow.get("id")));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM t_virus_scan_task WHERE id = ?", Integer.class, freeTaskId));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_virus_scan_task WHERE id = ?", Integer.class, refTaskId));
        assertTrue(((Number) taskRow.get("skippedReferencedRows")).longValue() >= 1L);

        Map<String, Object> artRun = service.run("artifacts", "manual", false);
        @SuppressWarnings("unchecked")
        Map<String, Object> artRow = ((List<Map<String, Object>>) artRun.get("results")).getFirst();
        createdRunIds.add(String.valueOf(artRow.get("id")));
        assertFalse(Files.exists(staleTmp));
        assertFalse(Files.exists(upgradeDir.resolve(oldDeletableKey)));
        assertEquals(0, jdbc.queryForObject("SELECT COUNT(*) FROM t_agent_upgrade_package WHERE id = ?", Integer.class, idOld));
        assertTrue(Files.exists(upgradeDir.resolve(tokenProtectedKey)));
        assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_agent_upgrade_package WHERE id = ?", Integer.class, idTok));
        assertTrue(Files.exists(upgradeDir.resolve(keepKey)));
        assertTrue(((Number) artRow.get("skippedReferencedRows")).longValue() >= 1L);
    }

    @Test
    void retentionEndpointsEnforceAdminRbacAndQuotaLagTelemetry() throws Exception {
        Instant fixedNow = Instant.parse("2026-12-07T12:00:00Z");
        Clock clock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        retentionProps.setLagWarnRows(1L);
        retentionProps.setLagCritRows(10L);
        String marker = "lag-" + UUID.randomUUID().toString().substring(0, 8);
        createdAuditActions.add(marker);
        jdbc.update("""
                INSERT INTO t_audit_log (method, path, status, cost_ms, action, critical, created_at)
                VALUES ('GET', '/api/hosts', 200, 1, ?, FALSE, ?)
                """, marker, dialect.timestamp(fixedNow.minus(Duration.ofDays(200))));

        DataRetentionService service = new DataRetentionService(retentionProps, jdbc, dialect, appProps, libProps, txManager, clock);
        PlatformHealthService health = buildHealthService(service, clock);
        @SuppressWarnings("unchecked")
        Map<String, Object> snap = health.snapshot();
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        assertEquals("degraded", checks.get("retention").get("status"));
        assertEquals("retention_cleanup_lag_warn", checks.get("retention").get("reason"));

        String jwtSecret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        JwtSecretHolder secretHolder = new JwtSecretHolder();
        ReflectionTestUtils.setField(secretHolder, "secret", jwtSecret);
        UserService users = new UserService(jdbc, txManager);
        JwtAuthInterceptor authInterceptor = new JwtAuthInterceptor(secretHolder, users);

        AuditService auditService = new AuditService(jdbc);
        auditService.setTransactionManager(txManager);
        OpsRetentionController controller = new OpsRetentionController(service);
        controller.setAuditService(auditService);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(authInterceptor)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        String adminToken = createUserSessionToken("admin", jwtSecret, users);
        String operatorToken = createUserSessionToken("operator", jwtSecret, users);
        String viewerToken = createUserSessionToken("viewer", jwtSecret, users);

        mvc.perform(get("/api/ops/retention"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/ops/retention").header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/ops/retention/run").header("Authorization", "Bearer " + operatorToken)
                .contentType("application/json").content("{\"domain\":\"all\",\"dryRun\":true}"))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/ops/retention").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.overallStatus").value("degraded"))
                .andExpect(jsonPath("$.data.domains.length()").value(8));

        mvc.perform(post("/api/ops/retention/run").header("Authorization", "Bearer " + adminToken)
                .contentType("application/json").content("{\"domain\":\"audit_logs\",\"dryRun\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.results[0].status").value("succeeded"))
                .andExpect(jsonPath("$.data.overview.totalExpiredBacklog").value(0));

        Integer auditCount = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_audit_log WHERE action = 'ops_retention_run' AND critical = TRUE",
                Integer.class);
        assertNotNull(auditCount);
        assertTrue(auditCount >= 1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void taskCleanupPreservesFindingsReferencedByTextRepairIds() {
        Instant now = Instant.parse("2026-12-07T12:00:00Z");
        var service = new DataRetentionService(retentionProps, jdbc, dialect, appProps, libProps, txManager,
                Clock.fixed(now, ZoneOffset.UTC));
        String suffix = UUID.randomUUID().toString();
        long task = jdbc.queryForObject("""
                INSERT INTO t_scan_task(task_no,type,scope,status,created_at) VALUES (?,1,'{}',2,?) RETURNING id
                """, Long.class, "scan-" + suffix, dialect.timestamp(now.minus(Duration.ofDays(200))));
        long repair = jdbc.queryForObject("""
                INSERT INTO t_fix_task(task_no,type,scope,targets,status) VALUES (?,2,'{}','[]',1) RETURNING id
                """, Long.class, "fix-" + suffix);
        try {
            long finding = jdbc.queryForObject("""
                    INSERT INTO t_vuln_finding(task_id,agent_id,cve_id,software,severity)
                    VALUES (?,?,'fixture','example',1) RETURNING id
                    """, Long.class, task, suffix);
            jdbc.update("INSERT INTO t_fix_record(task_id,agent_id,ref_type,ref_id) VALUES (?,?,'vuln_finding',?)",
                    repair, suffix, String.valueOf(finding));
            var result = service.run("tasks", "manual", false);
            var run = ((List<Map<String, Object>>) result.get("results")).getFirst();
            assertEquals("succeeded", run.get("status"), String.valueOf(run.get("error")));
            assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM t_vuln_finding WHERE id=?", Integer.class, finding));
            var domains = (List<Map<String, Object>>) service.overview().get("domains");
            long pending = domains.stream().filter(d -> "tasks".equals(d.get("domain")))
                    .mapToLong(d -> ((Number) d.get("expiredRowsPending")).longValue()).findFirst().orElseThrow();
            jdbc.update("DELETE FROM t_fix_record WHERE task_id=?", repair);
            var eligible = (List<Map<String, Object>>) service.overview().get("domains");
            assertEquals(pending + 1, eligible.stream().filter(d -> "tasks".equals(d.get("domain")))
                    .mapToLong(d -> ((Number) d.get("expiredRowsPending")).longValue()).findFirst().orElseThrow());
            service.run("tasks", "manual", false);
            assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM t_scan_task WHERE id=?", Integer.class, task));
            assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM t_vuln_finding WHERE id=?", Integer.class, finding));
        } finally {
            jdbc.update("DELETE FROM t_fix_record WHERE task_id=?", repair);
            jdbc.update("DELETE FROM t_fix_task WHERE id=?", repair);
            jdbc.update("DELETE FROM t_vuln_finding WHERE task_id=?", task);
            jdbc.update("DELETE FROM t_scan_task WHERE id=?", task);
        }
    }

    @Test
    void rejectedRetentionMustNotLeaveArchivesOrRemovePackageFiles() throws Exception {
        Instant now = Instant.parse("2026-12-07T12:00:00Z");
        String key = "old-" + UUID.randomUUID() + ".bin";
        Path old = root.resolve("upgrade").resolve(key);
        Files.writeString(old, "prior-package");
        Path temp = root.resolve("upgrade/upload-stale-rev016.pkg");
        Files.writeString(temp, "prior-upload");
        Files.setLastModifiedTime(temp, FileTime.from(now.minus(Duration.ofHours(30))));
        retentionProps.setRetainUpgradeVersionsPerPlatform(1);
        long id = insertUpgradePkg("1.0.0", "linux-amd64", key, now.minus(Duration.ofDays(10)));
        createdUpgradePkgs.add(id);
        createdUpgradePkgs.add(insertUpgradePkg("2.0.0", "linux-amd64", "new-" + key, now));
        String marker = "rev016-" + UUID.randomUUID();
        createdAuditActions.add(marker);
        jdbc.update("""
                INSERT INTO t_audit_log (method, path, status, cost_ms, action, critical, created_at)
                VALUES ('POST', '/fixture', 200, 1, ?, FALSE, ?)
                """, marker, dialect.timestamp(now.minus(Duration.ofDays(200))));
        var audit = new AuditService(new JdbcTemplate(pool) {
            @Override
            public int update(String sql, Object... args) {
                if (sql.contains("INSERT INTO t_audit_log")) {
                    return super.update("INSERT INTO t_audit_log (method, path, status) VALUES (NULL, NULL, NULL)");
                }
                return super.update(sql, args);
            }
        });
        audit.setTransactionManager(txManager);
        var controller = new OpsRetentionController(new DataRetentionService(retentionProps, jdbc, dialect,
                appProps, libProps, txManager, Clock.fixed(now, ZoneOffset.UTC)));
        controller.setAuditService(audit);
        var mvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(audit)).build();
        int runs = jdbc.queryForObject("SELECT COUNT(*) FROM t_retention_run", Integer.class);
        for (String domain : List.of("artifacts", "audit_logs")) {
            mvc.perform(post("/api/ops/retention/run").contentType("application/json")
                            .content("{\"domain\":\"" + domain + "\",\"dryRun\":false}"))
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$.msg").value("关键操作审计写入失败，操作已拒绝"));
        }
        assertAll(
                () -> assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_agent_upgrade_package WHERE id=?", Integer.class, id)),
                () -> assertEquals(1, jdbc.queryForObject("SELECT COUNT(*) FROM t_audit_log WHERE action=?", Integer.class, marker)),
                () -> assertEquals(runs, jdbc.queryForObject("SELECT COUNT(*) FROM t_retention_run", Integer.class)),
                () -> assertEquals("prior-package", Files.readString(old)),
                () -> assertEquals("prior-upload", Files.readString(temp)),
                () -> assertFalse(Files.exists(root.resolve("archives/audit_logs"))));
    }

    private long insertUpgradePkg(String version, String platform, String key, Instant createdAt) {
        return jdbc.queryForObject("""
                INSERT INTO t_agent_upgrade_package (version, platform, package_key, sha256, size, notes, created_at)
                VALUES (?, ?, ?, ?, 128, 'fixture', ?) RETURNING id
                """, Long.class, version, platform, key, "b".repeat(64), dialect.timestamp(createdAt));
    }

    private PlatformHealthService buildHealthService(DataRetentionService retentionService, Clock clock) {
        readiness = new BusinessReadiness(pool);
        AuditService auditService = new AuditService(jdbc);
        auditService.setTransactionManager(txManager);
        ClusterProperties clusterProps = new ClusterProperties(dialect);
        clusterProps.setEnabled(false);
        MetricsForwarder metricsForwarder = mock(MetricsForwarder.class);
        when(metricsForwarder.statistics()).thenReturn(Map.of("records", 0L, "dropped", 0L, "failed", 0L));
        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 8_000_000_000L, 20, 7629L, "")
        );
        PlatformHealthService svc = new PlatformHealthService(
                new OpsHealthProperties(), jdbc, pool, appProps, libProps, clusterProps,
                mock(ClusterRuntime.class), readiness, dialect, auditService,
                new EngineStatusService(jdbc), metricsForwarder,
                new SecurityEventService(jdbc, mock(NotifyService.class), dialect), okDisk, clock);
        svc.setRetentionService(retentionService);
        return svc;
    }

    private String createUserSessionToken(String roleName, String secret, UserService users) {
        long roleId = switch (roleName) {
            case "admin" -> 1L;
            case "operator" -> 3L;
            default -> 2L;
        };
        String username = "bkl047-" + roleName + "-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("""
                INSERT INTO t_user (username, password_hash, real_name, role_id, status)
                VALUES (?, 'fixture-hash', ?, ?, 1)
                """, username, "User " + roleName, roleId);
        Long uid = jdbc.queryForObject("SELECT id FROM t_user WHERE username = ?", Long.class, username);
        assertNotNull(uid);
        createdUsers.add(uid);
        String sid = users.createSession(new UserService.UserProfile(uid, username, username, roleName, "", 0L), 3600);
        return JwtUtil.sign(secret, Map.of("uid", uid, "username", username, "role", roleName, "sid", sid), 3600);
    }
}
