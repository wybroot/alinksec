package com.alinksec.bootstrap;

import com.alinksec.common.util.JwtUtil;
import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.rest.JwtAuthInterceptor;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.gateway.rest.OpsHealthController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.service.alert.SecurityEventService;
import com.alinksec.service.audit.AuditEntry;
import com.alinksec.service.audit.AuditPersistenceException;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.cluster.BusinessReadiness;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.metrics.MetricsForwarder;
import com.alinksec.service.notify.NotifyService;
import com.alinksec.service.ops.LatencyTelemetryService;
import com.alinksec.service.ops.OpsHealthProperties;
import com.alinksec.service.ops.PlatformHealthService;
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

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * 平台运维健康巡检、故障注入告警、自动恢复与 RBAC 集成测试（BKL-048）。
 */
class OpsHealthIntegrationTest {

    @TempDir
    Path root;

    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager txManager;
    DatabaseDialect dialect;
    AlinkSecProperties appProps;
    OpsHealthProperties opsProps;
    BusinessReadiness businessReadiness;
    MetricsForwarder metricsForwarder;

    final List<String> agentIds = new ArrayList<>();
    final List<String> commandIds = new ArrayList<>();
    final List<Long> channelIds = new ArrayList<>();
    final List<Long> userIds = new ArrayList<>();
    final List<String> deliveryAlertNos = new ArrayList<>();

    @BeforeEach
    void setup() throws Exception {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("ops-health.db"));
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

        appProps = new AlinkSecProperties();
        appProps.getDatabase().setType(pg ? "postgres" : "sqlite");
        appProps.getServer().setCertDir(root.resolve("certs").toString());
        appProps.getSignature().setStorageDir(root.resolve("sig").toString());
        appProps.getPatch().setStorageDir(root.resolve("patch").toString());
        appProps.getUpgrade().setStorageDir(root.resolve("upgrade").toString());
        Files.createDirectories(root.resolve("certs"));

        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }

        jdbc = new JdbcTemplate(pool);
        txManager = new DataSourceTransactionManager(pool);
        dialect = new DatabaseDialect(appProps);
        opsProps = new OpsHealthProperties();
        businessReadiness = new BusinessReadiness(pool);
        metricsForwarder = mock(MetricsForwarder.class);
        when(metricsForwarder.statistics()).thenReturn(Map.of("records", 0L, "dropped", 0L, "failed", 0L));
    }

    @AfterEach
    void cleanup() {
        if (businessReadiness != null) {
            businessReadiness.close();
        }
        if (jdbc != null) {
            jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no IN (SELECT alert_no FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health')");
            for (String alertNo : deliveryAlertNos) {
                jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no = ?", alertNo);
            }
            jdbc.update("DELETE FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health'");
            for (Long chId : channelIds) {
                jdbc.update("DELETE FROM t_notify_channel WHERE id = ?", chId);
            }
            for (String cmdId : commandIds) {
                jdbc.update("DELETE FROM t_command WHERE cmd_id = ?", cmdId);
            }
            for (String agentId : agentIds) {
                jdbc.update("DELETE FROM t_alert WHERE agent_id = ?", agentId);
                jdbc.update("DELETE FROM t_protection_status WHERE agent_id = ?", agentId);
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

    private PlatformHealthService buildService(
            BusinessReadiness readiness,
            AuditService auditService,
            PlatformHealthService.DiskProbe diskProbe,
            Clock clock) {
        LibraryProperties libProps = new LibraryProperties();
        libProps.setWorkDir(root.resolve("libraries").toString());
        ClusterProperties clusterProps = new ClusterProperties(dialect);
        clusterProps.setEnabled(false);
        ClusterRuntime clusterRuntime = mock(ClusterRuntime.class);
        NotifyService notifyService = mock(NotifyService.class);
        SecurityEventService securityEvents = new SecurityEventService(jdbc, notifyService, dialect);
        EngineStatusService engineStatus = new EngineStatusService(jdbc);

        return new PlatformHealthService(
                opsProps,
                jdbc,
                pool,
                appProps,
                libProps,
                clusterProps,
                clusterRuntime,
                readiness,
                dialect,
                auditService,
                engineStatus,
                metricsForwarder,
                securityEvents,
                diskProbe,
                clock
        );
    }

    private String createUserSessionToken(String roleName, String secret) {
        long roleId = switch (roleName) {
            case "admin" -> 1L;
            case "operator" -> 3L;
            default -> 2L;
        };
        String username = "bkl048-" + roleName + "-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("""
                INSERT INTO t_user (username, password_hash, real_name, role_id, status)
                VALUES (?, 'fixture-hash', ?, ?, 1)
                """, username, "User " + roleName, roleId);
        Long uid = jdbc.queryForObject("SELECT id FROM t_user WHERE username = ?", Long.class, username);
        assertNotNull(uid);
        userIds.add(uid);
        UserService users = new UserService(jdbc, txManager);
        String sid = users.createSession(new UserService.UserProfile(uid, username, username, roleName, "", 0L), 3600);
        return JwtUtil.sign(secret, Map.of("uid", uid, "username", username, "role", roleName, "sid", sid), 3600);
    }

    @Test
    @SuppressWarnings("unchecked")
    void faultsTriggerPlatformAlertsAndRecoverAutomaticallyAcrossDomains() throws Exception {
        Instant fixedNow = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        AtomicBoolean diskFull = new AtomicBoolean(false);
        PlatformHealthService.DiskProbe diskProbe = paths -> List.of(
                diskFull.get()
                        ? new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 64L * 1024 * 1024, 98, 64L, "")
                        : new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 5_000_000_000L, 50, 4768L, "")
        );

        JdbcTemplate auditJdbc = spy(jdbc);
        AtomicBoolean failAuditSink = new AtomicBoolean(false);
        doAnswer(inv -> {
            if (failAuditSink.get()) {
                throw new IllegalStateException("simulated audit write failure");
            }
            return inv.callRealMethod();
        }).when(auditJdbc).update(contains("INSERT INTO t_audit_log"), any(Object[].class));
        AuditService auditService = new AuditService(auditJdbc);
        auditService.setTransactionManager(txManager);

        AtomicReference<Boolean> readinessOk = new AtomicReference<>(true);
        BusinessReadiness mockReadiness = mock(BusinessReadiness.class);
        when(mockReadiness.ready()).thenAnswer(inv -> readinessOk.get());

        Path backupStatus = root.resolve("backup-status.json");
        Files.writeString(backupStatus, """
                {"status":"ok","failures":0,"interruptedJournal":false,"lastSuccessAt":"%s"}
                """.formatted(fixedNow.minusSeconds(1800)));
        opsProps.setBackupStatusFile(backupStatus.toString());

        PlatformHealthService svc = buildService(mockReadiness, auditService, diskProbe, fixedClock);

        // 1. Healthy baseline produces overall=ok and zero open platform_health alerts.
        Map<String, Object> baseline = svc.evaluateAndNotify();
        assertEquals("ok", baseline.get("overall"));
        assertEquals(0, jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health' AND status IN (0, 1)",
                Integer.class));

        // 2. Disk full + stale command + exhausted notification + backup failure + engine unavailable -> alerts fire.
        diskFull.set(true);

        String agentId = "bkl048-agent-" + UUID.randomUUID().toString().substring(0, 8);
        agentIds.add(agentId);
        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, protect_enabled)
                VALUES (?, ?, '192.0.2.48', 1, 1, TRUE)
                """, agentId, "host-" + agentId);
        jdbc.update("""
                INSERT INTO t_protection_status (agent_id, contract, coverage, observed_at)
                VALUES (?, 1, ?, ?)
                """, agentId, """
                {
                  "observed_at": %d,
                  "policy_version": "v1",
                  "apply_state": "failed",
                  "apply_version": "v1",
                  "apply_error": "policy_error",
                  "apply_at": %d,
                  "engines": {
                    "process": {"state":"unavailable","action":"alert_only","dependency":"netlink","issue":"events_dropped","enabled_rules":1,"total_rules":1,"coverage_count":0,"active_rule_ids":["PR-1"]},
                    "file_tamper": {"state":"ready","action":"alert_only","dependency":"inotify","issue":"","enabled_rules":1,"total_rules":1,"coverage_count":1,"active_rule_ids":["FI-1"]},
                    "login": {"state":"ready","action":"alert_only","dependency":"auth_log","issue":"","enabled_rules":1,"total_rules":1,"coverage_count":1,"active_rule_ids":["LG-1"]},
                    "decoy": {"state":"ready","action":"alert_only","dependency":"inotify","issue":"","enabled_rules":1,"total_rules":1,"coverage_count":1,"active_rule_ids":["DC-1"]}
                  }
                }
                """.formatted(fixedNow.toEpochMilli(), fixedNow.toEpochMilli()), fixedNow.toEpochMilli());

        opsProps.setCommandBacklogWarn(1);
        opsProps.setCommandBacklogCrit(5);
        String cmdId = "cmd-bkl048-" + UUID.randomUUID().toString().substring(0, 8);
        commandIds.add(cmdId);
        jdbc.update("""
                INSERT INTO t_command (cmd_id, agent_id, type, payload, status, created_at)
                VALUES (?, ?, 'COLLECT_NOW', '{}', 0, ?)
                """, cmdId, agentId, dialect.timestampBefore(Duration.ofSeconds(600)));

        jdbc.update("""
                INSERT INTO t_notify_channel (name, type, webhook_url, min_severity, enabled)
                VALUES ('bkl048-ch', 'webhook', 'https://example.invalid/hook', 2, TRUE)
                """);
        Long chId = jdbc.queryForObject("SELECT MAX(id) FROM t_notify_channel WHERE name = 'bkl048-ch'", Long.class);
        assertNotNull(chId);
        channelIds.add(chId);
        String dummyAlertNo = "ALT-BKL048-DUMMY-" + UUID.randomUUID().toString().substring(0, 8);
        deliveryAlertNos.add(dummyAlertNo);
        jdbc.update("""
                INSERT INTO t_alert_notify_delivery (alert_no, channel_id, attempts, last_error)
                VALUES (?, ?, 5, 'webhook_timeout')
                """, dummyAlertNo, chId);

        Files.writeString(backupStatus, """
                {"status":"critical","failures":2,"interruptedJournal":true,"lastSuccessAt":"%s"}
                """.formatted(fixedNow.minus(Duration.ofDays(2))));

        Map<String, Object> faultSnap = svc.evaluateAndNotify();
        assertEquals("critical", faultSnap.get("overall"));
        Map<String, Map<String, Object>> faultChecks = (Map<String, Map<String, Object>>) faultSnap.get("checks");
        assertEquals("critical", faultChecks.get("disk").get("status"));
        assertEquals("degraded", faultChecks.get("queue").get("status"));
        assertEquals("critical", faultChecks.get("engines").get("status"));
        assertEquals("critical", faultChecks.get("backup").get("status"));

        Integer openCount = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health' AND status IN (0, 1)",
                Integer.class);
        assertNotNull(openCount);
        assertEquals(4, openCount);

        // 3. Audit critical failure also flips audit check to critical.
        failAuditSink.set(true);
        assertThrows(AuditPersistenceException.class, () ->
                auditService.recordCritical(new AuditEntry(
                        1L, "admin", "POST", "/api/ops/health/check", "127.0.0.1", 200, 1,
                        "ops_health_check", "platform_health", "platform", null, true, 0, true, "test")));
        failAuditSink.set(false);
        Map<String, Object> afterAuditFail = svc.evaluateAndNotify();
        assertEquals("critical", ((Map<String, Map<String, Object>>) afterAuditFail.get("checks")).get("audit").get("status"));

        // 4. Recover injected faults -> previously opened platform alerts auto-resolve (audit stays critical because counter is cumulative).
        diskFull.set(false);
        jdbc.update("DELETE FROM t_command WHERE cmd_id = ?", cmdId);
        jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no = ?", dummyAlertNo);
        jdbc.update("DELETE FROM t_protection_status WHERE agent_id = ?", agentId);
        jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
        Files.writeString(backupStatus, """
                {"status":"ok","failures":0,"interruptedJournal":false,"lastSuccessAt":"%s"}
                """.formatted(fixedNow.minusSeconds(300)));

        Map<String, Object> recovered = svc.evaluateAndNotify();
        Map<String, Map<String, Object>> recChecks = (Map<String, Map<String, Object>>) recovered.get("checks");
        assertEquals("ok", recChecks.get("disk").get("status"));
        assertEquals("ok", recChecks.get("queue").get("status"));
        assertEquals("ok", recChecks.get("engines").get("status"));
        assertEquals("ok", recChecks.get("backup").get("status"));

        Integer resolvedFour = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_alert WHERE agent_id = 'platform' AND event_type = 'platform_health' AND rule_id IN ('PLATFORM-HEALTH-DISK','PLATFORM-HEALTH-QUEUE','PLATFORM-HEALTH-ENGINES','PLATFORM-HEALTH-BACKUP') AND status = 2",
                Integer.class);
        assertEquals(4, resolvedFour);

        // 5. Database outage: snapshot() does not throw and reports database=critical; evaluateAndNotify() skips DB alert writes.
        readinessOk.set(false);
        Map<String, Object> dbOutage = svc.evaluateAndNotify();
        assertEquals("critical", dbOutage.get("overall"));
        assertEquals("critical", ((Map<String, Map<String, Object>>) dbOutage.get("checks")).get("database").get("status"));

        // 6. Prometheus exposition output.
        readinessOk.set(true);
        String prom = svc.prometheusMetrics();
        assertTrue(prom.contains("# TYPE alinksec_platform_health_overall gauge"));
        assertTrue(prom.contains("alinksec_platform_health_check_status{check=\"database\"} 0"));
        assertTrue(prom.contains("alinksec_platform_audit_critical_write_failures_total 1"));
        assertTrue(prom.contains("alinksec_platform_optional_engine_hosts{engine=\"clamav\",state=\"ready\"}"));
        assertTrue(prom.contains("alinksec_platform_optional_engine_hosts{engine=\"yara\",state=\"ready\"}"));
        assertTrue(prom.contains("alinksec_platform_optional_engine_hosts{engine=\"scap\",state=\"ready\"}"));
    }

    @Test
    void opsHealthEndpointsEnforceAdminRbacAndAuditManualCheck() throws Exception {
        String jwtSecret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        JwtSecretHolder secretHolder = new JwtSecretHolder();
        ReflectionTestUtils.setField(secretHolder, "secret", jwtSecret);
        UserService users = new UserService(jdbc, txManager);
        JwtAuthInterceptor authInterceptor = new JwtAuthInterceptor(secretHolder, users);

        AuditService auditService = new AuditService(jdbc);
        auditService.setTransactionManager(txManager);

        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 8_000_000_000L, 20, 7629L, "")
        );
        PlatformHealthService svc = buildService(businessReadiness, auditService, okDisk, Clock.systemUTC());
        OpsHealthController controller = new OpsHealthController(svc);
        controller.setAuditService(auditService);

        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(authInterceptor)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        String adminToken = createUserSessionToken("admin", jwtSecret);
        String operatorToken = createUserSessionToken("operator", jwtSecret);
        String viewerToken = createUserSessionToken("viewer", jwtSecret);

        mvc.perform(get("/api/ops/health"))
                .andExpect(status().isUnauthorized());

        mvc.perform(get("/api/ops/health").header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/ops/health").header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden());

        mvc.perform(post("/api/ops/health/check").header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden());

        mvc.perform(get("/api/ops/health").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.overall").value("ok"))
                .andExpect(jsonPath("$.data.checks.backup.status").value("external"))
                .andExpect(jsonPath("$.data.optionalEngines.length()").value(3))
                .andExpect(jsonPath("$.data.optionalEngines[0].engine").value("clamav"))
                .andExpect(jsonPath("$.data.optionalEngines[0].defaultEnabled").value(false))
                .andExpect(jsonPath("$.data.optionalEngines[0].queryError").value(""))
                .andExpect(jsonPath("$.data.optionalEngines[1].engine").value("yara"))
                .andExpect(jsonPath("$.data.optionalEngines[1].queryError").value(""))
                .andExpect(jsonPath("$.data.optionalEngines[2].engine").value("scap"))
                .andExpect(jsonPath("$.data.optionalEngines[2].queryError").value(""));

        mvc.perform(post("/api/ops/health/check").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.overall").value("ok"));

        mvc.perform(get("/api/ops/health/prometheus").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("alinksec_platform_health_overall 0")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("alinksec_platform_latency_p95_ms{metric=\"command_dispatch_to_ack\"}")));

        Integer auditCount = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_audit_log WHERE action = 'ops_health_check' AND critical = TRUE",
                Integer.class);
        assertNotNull(auditCount);
        assertTrue(auditCount >= 1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void bkl043LatencyTelemetryReportsPercentilesAndExcludesOfflineAndClockSkew() {
        Instant fixedNow = Instant.parse("2026-12-19T12:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        LatencyTelemetryService telemetry = new LatencyTelemetryService(fixedClock);

        // 0 samples -> insufficient_samples and null percentiles (never fabricated).
        List<Map<String, Object>> emptySnap = telemetry.snapshot();
        assertEquals(3, emptySnap.size());
        assertEquals("insufficient_samples", emptySnap.get(0).get("status"));
        assertNull(emptySnap.get(0).get("p95Ms"));

        // Live command dispatch -> ack samples plus out-of-range excluded samples.
        telemetry.recordCommandLatencyMs(120);
        telemetry.recordCommandLatencyMs(240);
        telemetry.recordCommandLatencyMs(480);
        telemetry.recordCommandLatencyMs(-5);
        telemetry.recordCommandLatencyMs(90_000);

        // Live alert event -> ingest samples plus offline replay (>300s) and negative clock skew.
        telemetry.recordSecurityEvent("process", fixedNow.toEpochMilli() - 350, "{}");
        telemetry.recordSecurityEvent("decoy_tamper", fixedNow.toEpochMilli() - 1200, "{\"response_latency_ms\":850}");
        telemetry.recordSecurityEvent("process", fixedNow.toEpochMilli() - 600_000, "{}"); // offline replay
        telemetry.recordSecurityEvent("process", fixedNow.toEpochMilli() + 15_000, "{}");  // clock skew

        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 6_000_000_000L, 40, 5722L, "")
        );
        BusinessReadiness readiness = mock(BusinessReadiness.class);
        when(readiness.ready()).thenReturn(true);
        PlatformHealthService svc = buildService(readiness, new AuditService(jdbc), okDisk, fixedClock);
        svc.setLatencyTelemetry(telemetry);

        Map<String, Object> health = svc.snapshot();
        List<Map<String, Object>> lat = (List<Map<String, Object>>) health.get("latencyTelemetry");
        assertNotNull(lat);
        assertEquals(3, lat.size());

        Map<String, Object> cmd = lat.get(0);
        assertEquals("command_dispatch_to_ack", cmd.get("key"));
        assertEquals(3L, cmd.get("sampleCount"));
        assertEquals(2L, cmd.get("excludedSamples"));
        assertEquals("within_target", cmd.get("status"));
        assertEquals(240L, cmd.get("p50Ms"));
        assertEquals(480L, cmd.get("p95Ms"));

        Map<String, Object> alert = lat.get(1);
        assertEquals("alert_event_to_ingest", alert.get("key"));
        assertEquals(2L, alert.get("sampleCount"));
        assertEquals(2L, alert.get("excludedSamples"));
        assertEquals("within_target", alert.get("status"));

        Map<String, Object> decoy = lat.get(2);
        assertEquals("decoy_local_response", decoy.get("key"));
        assertEquals(1L, decoy.get("sampleCount"));
        assertEquals(850L, decoy.get("p95Ms"));
        assertEquals("within_target", decoy.get("status"));

        String prom = svc.prometheusMetrics();
        assertTrue(prom.contains("alinksec_platform_latency_p95_ms{metric=\"command_dispatch_to_ack\"} 480"));
        assertTrue(prom.contains("alinksec_platform_latency_excluded_samples{metric=\"alert_event_to_ingest\"} 2"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void bkl031AndBkl017CertificateExpiryAndAssetFreshnessMonitoredAndExported() {
        Instant fixedNow = Instant.parse("2026-12-19T12:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        String agentSoon = "bkl031-cert-soon-" + UUID.randomUUID().toString().substring(0, 8);
        String agentFresh = "bkl031-cert-ok-" + UUID.randomUUID().toString().substring(0, 8);
        agentIds.add(agentSoon);
        agentIds.add(agentFresh);

        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, last_heartbeat, cert_expires_at, pending_cert_serial)
                VALUES (?, 'cert-soon-host', '10.0.8.1', 1, 1, ?, ?, 'pending-serial-01')
                """, agentSoon, dialect.timestamp(fixedNow), fixedNow.plus(Duration.ofDays(3)).toEpochMilli());
        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, last_heartbeat, cert_expires_at)
                VALUES (?, 'cert-ok-host', '10.0.8.2', 1, 1, ?, ?)
                """, agentFresh, dialect.timestamp(fixedNow), fixedNow.plus(Duration.ofDays(180)).toEpochMilli());

        jdbc.update("""
                INSERT INTO t_asset_collection_state (agent_id, category, sequence, status, collected_at, received_at, succeeded_sequence, succeeded_collected_at, succeeded_received_at)
                VALUES (?, 'ports', 2, 'failed', ?, ?, 1, ?, ?)
                """, agentSoon, fixedNow.toEpochMilli(), fixedNow.toEpochMilli(),
                fixedNow.minus(Duration.ofHours(36)).toEpochMilli(), fixedNow.minus(Duration.ofHours(36)).toEpochMilli());
        jdbc.update("""
                INSERT INTO t_asset_collection_state (agent_id, category, sequence, status, collected_at, received_at, succeeded_sequence, succeeded_collected_at, succeeded_received_at)
                VALUES (?, 'ports', 3, 'complete', ?, ?, 3, ?, ?)
                """, agentFresh, fixedNow.toEpochMilli(), fixedNow.toEpochMilli(),
                fixedNow.toEpochMilli(), fixedNow.toEpochMilli());

        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 6_000_000_000L, 40, 5722L, "")
        );
        BusinessReadiness readiness = mock(BusinessReadiness.class);
        when(readiness.ready()).thenReturn(true);
        PlatformHealthService svc = buildService(readiness, new AuditService(jdbc), okDisk, fixedClock);

        Map<String, Object> snap = svc.evaluateAndNotify();
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        Map<String, Object> certs = checks.get("certificates");
        assertNotNull(certs);
        assertEquals("critical", certs.get("status"));
        assertEquals("agent_cert_expiring_7d", certs.get("reason"));
        assertTrue(((Number) certs.get("expiring7d")).longValue() >= 1L);
        assertTrue(((Number) certs.get("pendingRotation")).longValue() >= 1L);
        List<Map<String, Object>> certAffected = (List<Map<String, Object>>) certs.get("affectedAgents");
        assertNotNull(certAffected);
        assertTrue(certAffected.stream().anyMatch(m -> agentSoon.equals(m.get("agentId"))
                && "expiring_7d".equals(m.get("state"))
                && Boolean.TRUE.equals(m.get("pendingRotation"))));

        List<Map<String, Object>> assets = (List<Map<String, Object>>) snap.get("assetFreshness");
        assertNotNull(assets);
        Map<String, Object> ports = assets.stream()
                .filter(m -> "ports".equals(m.get("category")))
                .findFirst().orElseThrow();
        assertEquals("", ports.get("queryError"));
        assertTrue(((Number) ports.get("complete")).longValue() >= 1L);
        assertTrue(((Number) ports.get("failed")).longValue() >= 1L);
        assertTrue(((Number) ports.get("stale")).longValue() >= 1L);

        String prom = svc.prometheusMetrics();
        assertTrue(prom.contains("alinksec_platform_agent_certs_expiring_7d "));
        assertTrue(prom.contains("alinksec_platform_asset_collection_hosts{category=\"ports\",state=\"failed\"} "));

        // Rotating certificate to +180d recovers check to ok and resolves open alert.
        jdbc.update("UPDATE t_agent SET cert_expires_at = ?, pending_cert_serial = NULL WHERE agent_id = ?",
                fixedNow.plus(Duration.ofDays(180)).toEpochMilli(), agentSoon);
        Map<String, Object> recovered = svc.evaluateAndNotify();
        Map<String, Object> certsAfter = ((Map<String, Map<String, Object>>) recovered.get("checks")).get("certificates");
        assertEquals("ok", certsAfter.get("status"));
        jdbc.update("DELETE FROM t_asset_collection_state WHERE agent_id IN (?, ?)", agentSoon, agentFresh);
    }

    @Test
    @SuppressWarnings("unchecked")
    void bkl048AgentRuntimeHealthAggregatesQueueWorkdirAndQuarantinePressure() {
        Instant fixedNow = Instant.parse("2026-12-19T12:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);
        String agentPressured = "bkl048-rt-pressure-" + UUID.randomUUID().toString().substring(0, 8);
        String agentHealthy = "bkl048-rt-ok-" + UUID.randomUUID().toString().substring(0, 8);
        agentIds.add(agentPressured);
        agentIds.add(agentHealthy);

        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, last_heartbeat)
                VALUES (?, 'rt-pressure-host', '10.0.9.1', 1, 1, ?)
                """, agentPressured, dialect.timestamp(fixedNow));
        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, status, last_heartbeat)
                VALUES (?, 'rt-ok-host', '10.0.9.2', 1, 1, ?)
                """, agentHealthy, dialect.timestamp(fixedNow));

        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, event_type, rule_id, title, severity, status, action_taken, detail, first_time, last_time)
                VALUES (?, ?, 'self_defense', 'agent-resources', 'Agent 资源状态', 2, 0, 'alert_only', ?, ?, ?)
                """, "ALT-RT-PRESSURE-" + UUID.randomUUID().toString().substring(0, 8), agentPressured, """
                {
                  "factor": 2,
                  "manual_paused": true,
                  "queue_stats": {"bytes": 268435456, "limitBytes": 268435456, "capacityRejected": 3},
                  "workdir_usage": {"totalBytes": 503316480, "hardLimitBytes": 503316480, "freeDiskBytes": 67108864, "budgetRejects": 1},
                  "quarantine_reconcile": {"scanned_objects": 4, "active_objects": 2, "review_required": 1, "corrupt_meta": 1}
                }
                """, dialect.timestamp(fixedNow), dialect.timestamp(fixedNow));
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, event_type, rule_id, title, severity, status, action_taken, detail, first_time, last_time)
                VALUES (?, ?, 'self_defense', 'agent-resources', 'Agent 资源状态', 1, 0, 'alert_only', ?, ?, ?)
                """, "ALT-RT-OK-" + UUID.randomUUID().toString().substring(0, 8), agentHealthy, """
                {
                  "factor": 1,
                  "manual_paused": false,
                  "queue_stats": {"bytes": 4096, "limitBytes": 268435456, "capacityRejected": 0},
                  "workdir_usage": {"totalBytes": 1048576, "hardLimitBytes": 503316480, "freeDiskBytes": 1073741824, "budgetRejects": 0},
                  "quarantine_reconcile": {"scanned_objects": 1, "active_objects": 1, "review_required": 0, "corrupt_meta": 0}
                }
                """, dialect.timestamp(fixedNow), dialect.timestamp(fixedNow));

        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 6_000_000_000L, 40, 5722L, "")
        );
        BusinessReadiness readiness = mock(BusinessReadiness.class);
        when(readiness.ready()).thenReturn(true);
        PlatformHealthService svc = buildService(readiness, new AuditService(jdbc), okDisk, fixedClock);

        Map<String, Object> snap = svc.snapshot();
        Map<String, Object> rt = (Map<String, Object>) snap.get("agentRuntimeHealth");
        assertNotNull(rt);
        assertEquals("", rt.get("queryError"));
        assertEquals("critical", rt.get("status"));
        assertTrue(((Number) rt.get("onlineHosts")).longValue() >= 2L);
        assertTrue(((Number) rt.get("observedHosts")).longValue() >= 2L);
        assertTrue(((Number) rt.get("backoffHosts")).longValue() >= 1L);
        assertTrue(((Number) rt.get("manualPausedHosts")).longValue() >= 1L);
        assertTrue(((Number) rt.get("queuePressureHosts")).longValue() >= 1L);
        assertTrue(((Number) rt.get("workdirPressureHosts")).longValue() >= 1L);
        assertTrue(((Number) rt.get("quarantineReviewHosts")).longValue() >= 1L);
        assertTrue(((Number) rt.get("quarantineCorruptHosts")).longValue() >= 1L);
        List<Map<String, Object>> rtAffected = (List<Map<String, Object>>) rt.get("affectedHosts");
        assertNotNull(rtAffected);
        Map<String, Object> pressuredRow = rtAffected.stream()
                .filter(m -> agentPressured.equals(m.get("agentId")))
                .findFirst().orElseThrow();
        assertEquals("critical", pressuredRow.get("severity"));
        List<String> issues = (List<String>) pressuredRow.get("issues");
        assertTrue(issues.containsAll(List.of("queue_pressure", "workdir_pressure", "quarantine_corrupt", "quarantine_review")));

        String prom = svc.prometheusMetrics();
        assertTrue(prom.contains("alinksec_platform_agent_runtime_hosts{state=\"queue_pressure\"} "));
        assertTrue(prom.contains("alinksec_platform_agent_runtime_hosts{state=\"workdir_pressure\"} "));
        assertTrue(prom.contains("alinksec_platform_agent_runtime_hosts{state=\"quarantine_corrupt\"} "));
    }
}
