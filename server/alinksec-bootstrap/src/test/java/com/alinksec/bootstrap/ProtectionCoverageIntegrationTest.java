package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.RptHeartbeat;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.ProtectionStatusService;
import com.alinksec.service.protect.WindowsLoginService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.file.Path;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** Dual-database integration tests for BKL-010 per-host, per-engine, and per-rule protection coverage. */
class ProtectionCoverageIntegrationTest {
    @TempDir Path root;
    HikariDataSource pool;
    JdbcTemplate jdbc;
    ProtectionStatusService service;
    EngineStatusService engineStatusService;
    List<String> agents = new ArrayList<>();
    List<String> tempRules = new ArrayList<>();

    @BeforeEach
    void setup() {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("protection-coverage.db"));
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
        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor().postProcessAfterInitialization(pool, "dataSource");
        }
        jdbc = new JdbcTemplate(pool);
        service = new ProtectionStatusService(jdbc);
        engineStatusService = new EngineStatusService(jdbc);
    }

    @AfterEach
    void close() {
        if (jdbc != null) {
            for (String id : agents) {
                jdbc.update("DELETE FROM t_command WHERE agent_id = ?", id);
                jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", id);
            }
            for (String ruleId : tempRules) {
                jdbc.update("DELETE FROM t_protect_rule WHERE rule_id = ?", ruleId);
            }
        }
        if (pool != null) {
            pool.close();
        }
    }

    private String addAgent(String suffix, int osType, int status, boolean protectEnabled) {
        String id = "bkl010-" + suffix + "-" + UUID.randomUUID();
        agents.add(id);
        jdbc.update("INSERT INTO t_agent(agent_id,hostname,ip,os_type,status,protect_enabled) VALUES(?,?,?,?,?,?)",
                id, "host-" + suffix, "192.0.2.50", osType, status, protectEnabled);
        return id;
    }

    private static Map<String, Object> healthyPayload(String version, String applyState, String applyVersion, String applyError, long now) {
        var proc = new LinkedHashMap<String, Object>();
        proc.put("state", "ready");
        proc.put("action", "kill");
        proc.put("dependency", "netlink_proc");
        proc.put("issue", "");
        proc.put("enabled_rules", 1);
        proc.put("total_rules", 1);
        proc.put("coverage_count", 1);
        proc.put("active_rule_ids", List.of("PR-0001"));

        var file = new LinkedHashMap<String, Object>();
        file.put("state", "ready");
        file.put("action", "restore");
        file.put("dependency", "file_monitor");
        file.put("issue", "");
        file.put("enabled_rules", 1);
        file.put("total_rules", 1);
        file.put("coverage_count", 5);
        file.put("active_rule_ids", List.of("PR-BKL010-FILE"));

        var login = new LinkedHashMap<String, Object>();
        login.put("state", "ready");
        login.put("action", "block_ip");
        login.put("dependency", "linux_auth_log");
        login.put("issue", "");
        login.put("enabled_rules", 1);
        login.put("total_rules", 1);
        login.put("coverage_count", 1);
        login.put("active_rule_ids", List.of("PR-BKL010-LOGIN"));

        var decoy = new LinkedHashMap<String, Object>();
        decoy.put("state", "ready");
        decoy.put("action", "alert_only");
        decoy.put("dependency", "decoy_files");
        decoy.put("issue", "");
        decoy.put("enabled_rules", 2);
        decoy.put("total_rules", 2);
        decoy.put("coverage_count", 4);
        decoy.put("active_rule_ids", List.of("PR-0010", "PR-0011"));

        var engines = new LinkedHashMap<String, Object>();
        engines.put("process", proc);
        engines.put("file_tamper", file);
        engines.put("login", login);
        engines.put("decoy", decoy);

        var root = new LinkedHashMap<String, Object>();
        root.put("observed_at", now);
        root.put("policy_version", version);
        root.put("apply_state", applyState);
        root.put("apply_version", applyVersion);
        root.put("apply_error", applyError);
        root.put("apply_at", now);
        root.put("engines", engines);
        return root;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> findHost(String agentId, String stateFilter) {
        var res = service.coverage(1, 100, agentId, stateFilter);
        var items = (List<Map<String, Object>>) res.get("items");
        return items.stream().filter(x -> agentId.equals(x.get("agent_id"))).findFirst().orElse(null);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> findEngine(Map<String, Object> host, String key) {
        return ((List<Map<String, Object>>) host.get("engines")).stream()
                .filter(e -> key.equals(e.get("key"))).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> findRule(Map<String, Object> host, String ruleId) {
        return ((List<Map<String, Object>>) host.get("rules")).stream()
                .filter(r -> ruleId.equals(r.get("rule_id"))).findFirst().orElseThrow();
    }

    @Test
    void separatesSyncedReadyFromOfflineFailedOutdatedStaleUnsupportedAndDegraded() {
        String expected = service.currentExpectedVersion();
        long now = System.currentTimeMillis();

        jdbc.update("""
                INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in)
                VALUES('PR-BKL010-FILE','Test File Rule','file_integrity','{"platforms":["linux"],"paths":["/etc/passwd"]}','["restore"]',3,TRUE,FALSE)
                """);
        tempRules.add("PR-BKL010-FILE");
        jdbc.update("""
                INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in)
                VALUES('PR-BKL010-LOGIN','Test Login Rule','login','{"platforms":["linux"],"failure_threshold":5}','["block_ip"]',3,TRUE,FALSE)
                """);
        tempRules.add("PR-BKL010-LOGIN");

        // 1. Synced healthy online Linux host (even with protect_enabled=false, runtime evidence governs!)
        String healthy = addAgent("healthy", 1, 1, false);
        service.heartbeat(healthy, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload(expected, "applied", expected, "", now)))
                .build());
        jdbc.update("INSERT INTO t_file_watch_status(agent_id,contract,coverage,observed_at) VALUES(?,1,?,?)",
                healthy, JsonUtils.write(Map.of("state", "watching", "roots", 1, "watches", 4, "last_sync_at", now)), now);
        jdbc.update("INSERT INTO t_clamav_status(agent_id,contract,coverage,observed_at) VALUES(?,1,?,?)",
                healthy, JsonUtils.write(Map.of("state", "disabled", "observed_at", now / 1000)), now);
        jdbc.update("INSERT INTO t_yara_status(agent_id,contract,coverage,observed_at) VALUES(?,1,?,?)",
                healthy, JsonUtils.write(Map.of("state", "disabled", "observed_at", now / 1000)), now);
        jdbc.update("INSERT INTO t_scap_status(agent_id,contract,coverage,observed_at) VALUES(?,1,?,?)",
                healthy, JsonUtils.write(Map.of("state", "disabled", "observed_at", now / 1000)), now);

        var hHealthy = findHost(healthy, "all");
        assertNotNull(hHealthy);
        assertEquals("effective", hHealthy.get("overall_state"));
        assertEquals("applied", hHealthy.get("policy_apply_state"));
        assertEquals(true, findEngine(hHealthy, "process").get("effective"));
        assertEquals(true, findEngine(hHealthy, "file_tamper").get("effective"));
        assertEquals(true, findEngine(hHealthy, "login").get("effective"));
        assertEquals(true, findEngine(hHealthy, "decoy").get("effective"));
        assertEquals(false, findEngine(hHealthy, "windows_login").get("applicable"));
        assertEquals("effective", findRule(hHealthy, "PR-0001").get("state"));
        assertEquals("kill", findRule(hHealthy, "PR-0001").get("effective_action"));
        assertEquals("effective", findRule(hHealthy, "PR-BKL010-FILE").get("state"));
        assertEquals("restore", findRule(hHealthy, "PR-BKL010-FILE").get("effective_action"));

        // 2. Offline host with protect_enabled=true -> NEVER effective
        String offline = addAgent("offline", 1, 2, true);
        service.heartbeat(offline, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload(expected, "applied", expected, "", now)))
                .build());
        var hOffline = findHost(offline, "offline");
        assertNotNull(hOffline);
        assertEquals("none", findRule(hOffline, "PR-0001").get("effective_action"));
        assertEquals("offline", hOffline.get("overall_state"));
        assertEquals(false, findEngine(hOffline, "process").get("effective"));
        assertEquals("offline", findEngine(hOffline, "process").get("state"));
        assertEquals("offline", findRule(hOffline, "PR-0001").get("state"));

        // 3. Policy apply failed host -> NEVER effective
        String failed = addAgent("failed", 1, 1, true);
        service.heartbeat(failed, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload("v0", "failed", expected, "invalid login rule", now)))
                .build());
        var hFailed = findHost(failed, "failed");
        assertNotNull(hFailed);
        assertEquals("none", findRule(hFailed, "PR-0001").get("effective_action"));
        assertEquals("failed", hFailed.get("overall_state"));
        assertEquals("failed", hFailed.get("policy_apply_state"));
        assertEquals("invalid login rule", hFailed.get("policy_apply_error"));
        assertEquals(false, findEngine(hFailed, "process").get("effective"));
        assertEquals("failed", findRule(hFailed, "PR-0001").get("state"));

        // 4. Policy version lag (outdated) -> NEVER effective
        String outdated = addAgent("outdated", 1, 1, true);
        service.heartbeat(outdated, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload("v0", "applied", "v0", "", now)))
                .build());
        var hOutdated = findHost(outdated, "outdated");
        assertNotNull(hOutdated);
        assertEquals("outdated", hOutdated.get("overall_state"));
        assertEquals("outdated", findEngine(hOutdated, "decoy").get("state"));
        assertEquals(false, findEngine(hOutdated, "decoy").get("effective"));
        assertEquals("outdated", findRule(hOutdated, "PR-0010").get("state"));

        // 5. Old Agent (contract=0) + policy_sync command failure -> unsupported/failed, NEVER effective
        String oldAgent = addAgent("old", 1, 1, true);
        service.heartbeat(oldAgent, RptHeartbeat.newBuilder().setProtectionStatusContract(0).build());
        jdbc.update("INSERT INTO t_command(cmd_id,agent_id,type,payload,status,result) VALUES(?,?,?,?,5,?)",
                "cmd-" + oldAgent, oldAgent, "policy_sync", "{}", JsonUtils.write(Map.of("message", "legacy apply error")));
        var hOld = findHost(oldAgent, "all");
        assertNotNull(hOld);
        assertEquals("failed", hOld.get("policy_apply_state"));
        assertEquals("unsupported", findEngine(hOld, "process").get("state"));
        assertEquals(false, findEngine(hOld, "process").get("effective"));

        // 6. Stale observation -> stale, NEVER effective
        String stale = addAgent("stale", 1, 1, true);
        service.heartbeat(stale, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload(expected, "applied", expected, "", 1000L)))
                .build());
        var hStale = findHost(stale, "stale");
        assertNotNull(hStale);
        assertEquals("none", findRule(hStale, "PR-0001").get("effective_action"));
        assertEquals("stale", hStale.get("overall_state"));
        assertEquals("stale", findEngine(hStale, "process").get("state"));
        assertEquals(false, findEngine(hStale, "process").get("effective"));

        // 7. Missing dependency / degraded engine (decoy writer unavailable + process fallback_polling)
        String degraded = addAgent("degraded", 1, 1, true);
        var degPayload = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var degEngines = (Map<String, Object>) degPayload.get("engines");
        @SuppressWarnings("unchecked")
        var degProc = (Map<String, Object>) degEngines.get("process");
        degProc.put("state", "degraded");
        degProc.put("dependency", "polling_only");
        degProc.put("issue", "fallback_polling");
        @SuppressWarnings("unchecked")
        var degDecoy = (Map<String, Object>) degEngines.get("decoy");
        degDecoy.put("state", "degraded");
        degDecoy.put("action", "isolate_only");
        degDecoy.put("dependency", "linux_writer_unavailable");
        degDecoy.put("issue", "writer_evidence_unavailable");
        degDecoy.put("rule_actions", Map.of("PR-0010", "isolate_only", "PR-0011", "isolate_only"));
        service.heartbeat(degraded, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(degPayload))
                .build());
        var hDegraded = findHost(degraded, "degraded");
        assertNotNull(hDegraded);
        assertEquals("degraded", hDegraded.get("overall_state"));
        assertEquals(false, findEngine(hDegraded, "process").get("effective"));
        assertEquals(false, findEngine(hDegraded, "decoy").get("effective"));
        assertEquals("degraded", findRule(hDegraded, "PR-0010").get("state"));
        assertEquals("isolate_only", findRule(hDegraded, "PR-0010").get("effective_action"));

        // EngineStatusService reflects reported runtime readiness without trusting protect_enabled
        var summaryEngines = engineStatusService.engines();
        var procSummary = summaryEngines.stream().filter(e -> "process".equals(e.get("key"))).findFirst().orElseThrow();
        assertEquals("reported-runtime", procSummary.get("evidence"));
        assertTrue(((Number) procSummary.get("ready")).longValue() >= 1L);
    }

    @Test
    void rejectsMalformedAndOversizedProtectionHeartbeats() {
        String id = addAgent("malformed", 1, 1, true);
        long now = System.currentTimeMillis();
        assertThrows(IllegalArgumentException.class, () -> service.heartbeat(id,
                RptHeartbeat.newBuilder().setProtectionStatusContract(1).setProtectionStatus("x".repeat(8193)).build()));

        var badState = healthyPayload("v1", "applied", "v1", "", now);
        @SuppressWarnings("unchecked")
        var engines = (Map<String, Object>) badState.get("engines");
        @SuppressWarnings("unchecked")
        var proc = (Map<String, Object>) engines.get("process");
        proc.put("state", "all-protected");
        assertThrows(IllegalArgumentException.class, () -> service.heartbeat(id,
                RptHeartbeat.newBuilder().setProtectionStatusContract(1).setProtectionStatus(JsonUtils.write(badState)).build()));

        var badApply = healthyPayload("v1", "bogus", "v1", "", now);
        assertThrows(IllegalArgumentException.class, () -> service.heartbeat(id,
                RptHeartbeat.newBuilder().setProtectionStatusContract(1).setProtectionStatus(JsonUtils.write(badApply)).build()));

        assertThrows(IllegalArgumentException.class, () -> service.coverage(0, 20, "", "all"));
        assertThrows(IllegalArgumentException.class, () -> service.coverage(1, 101, "", "all"));
        assertThrows(IllegalArgumentException.class, () -> service.coverage(1, 20, "", "invalid_filter"));
    }

    @Test
    void reportsIndependentPerRuleEffectiveActionsForMixedDecoyAndBehaviorRules() {
        long now = System.currentTimeMillis();
        String expected = "v" + jdbc.queryForObject("SELECT version FROM t_policy_state WHERE id = 1", Long.class);

        // Host with PR-0010=kill_and_isolate (degraded on Linux) and PR-0011=alert_only (ready).
        String mixedId = addAgent("mixed-decoy", 1, 1, true);
        var payload = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var engines = (Map<String, Object>) payload.get("engines");
        @SuppressWarnings("unchecked")
        var decoy = (Map<String, Object>) engines.get("decoy");
        decoy.put("state", "degraded");
        decoy.put("action", "isolate_only");
        decoy.put("dependency", "linux_writer_unavailable");
        decoy.put("issue", "writer_evidence_unavailable");
        decoy.put("active_rule_ids", List.of("PR-0010", "PR-0011"));
        decoy.put("rule_states", Map.of("PR-0010", "degraded", "PR-0011", "ready"));
        decoy.put("rule_actions", Map.of("PR-0010", "isolate_only", "PR-0011", "alert_only"));

        service.heartbeat(mixedId, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(payload))
                .build());

        var host = findHost(mixedId, "all");
        assertNotNull(host);
        assertEquals("degraded", findRule(host, "PR-0010").get("state"));
        assertEquals("isolate_only", findRule(host, "PR-0010").get("effective_action"));
        assertEquals("effective", findRule(host, "PR-0011").get("state"));
        assertEquals("alert_only", findRule(host, "PR-0011").get("effective_action"));

        // Reject invalid rule_actions / rule_states values at heartbeat boundary.
        var badRuleAction = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var badDecoy = (Map<String, Object>) ((Map<String, Object>) badRuleAction.get("engines")).get("decoy");
        badDecoy.put("rule_actions", Map.of("PR-0011", "bogus_action"));
        assertThrows(IllegalArgumentException.class, () -> service.heartbeat(mixedId,
                RptHeartbeat.newBuilder().setProtectionStatusContract(1).setProtectionStatus(JsonUtils.write(badRuleAction)).build()));
    }

    @Test
    void truncatedActiveIdsDoNotTurnAnEngineSummaryIntoASingleRuleAction() {
        String host = addAgent("rev017-truncated", 1, 1, true);
        String expected = service.currentExpectedVersion();
        var payload = healthyPayload(expected, "applied", expected, "", System.currentTimeMillis());
        @SuppressWarnings("unchecked")
        var proc = (Map<String, Object>) ((Map<String, Object>) payload.get("engines")).get("process");
        proc.put("enabled_rules", 2);
        proc.put("total_rules", 2);
        proc.put("coverage_count", 2);
        // The legacy payload lists only PR-0001, but another rule may own the kill action.
        service.heartbeat(host, RptHeartbeat.newBuilder().setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(payload)).build());
        var rule = findRule(findHost(host, "all"), "PR-0001");
        assertEquals("effective", rule.get("state"));
        assertEquals("unknown", rule.get("effective_action"));
        assertEquals("rule_action_unreported", rule.get("issue"));

        proc.put("rule_actions", Map.of("PR-0001", "alert_only"));
        service.heartbeat(host, RptHeartbeat.newBuilder().setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(payload)).build());
        var updated = findRule(findHost(host, "all"), "PR-0001");
        assertEquals("alert_only", updated.get("effective_action"));
        assertEquals("", updated.get("issue"));
    }

    @Test
    void windowsLoginCountersCannotIdentifyAnActiveRuleOrItsAction() {
        String host = addAgent("rev017-windows", 2, 1, true);
        String expected = service.currentExpectedVersion();
        String id = "PR-REV017-WIN-ALERT";
        tempRules.add(id);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                id, "Windows login", "login", JsonUtils.write(Map.of("platforms", List.of("windows"), "windows_contract", 1)),
                JsonUtils.write(List.of("alert")), 2);
        var payload = healthyPayload(expected, "applied", expected, "", System.currentTimeMillis());
        service.heartbeat(host, RptHeartbeat.newBuilder().setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(payload)).build());

        var windows = new WindowsLoginService(jdbc);
        var counters = WindowsLoginIntegrationTest.coverage("polling", "");
        for (int blocks : List.of(1, 0)) {
            counters.put("active_blocks", blocks);
            windows.heartbeat(host, RptHeartbeat.newBuilder().setWindowsLoginContract(1)
                    .setWindowsLoginStatus(JsonUtils.write(counters)).build());
            var item = findHost(host, "all");
            assertEquals("ready", findEngine(item, "windows_login").get("state"));
            var rule = findRule(item, id);
            assertEquals("unknown", rule.get("state"));
            assertEquals(false, rule.get("active_on_host"));
            assertEquals("unknown", rule.get("effective_action"));
            assertEquals("rule_status_unreported", rule.get("issue"));
        }
    }

    @Test
    void reportsIndependentRuleActionsForProcessFileLoginAndHandlesUnavailableAuthLog() {
        long now = System.currentTimeMillis();
        String expected = "v" + jdbc.queryForObject("SELECT version FROM t_policy_state WHERE id = 1", Long.class);

        String procAlertId = "PR-REV017-PROC-ALERT";
        String procKillId = "PR-REV017-PROC-KILL";
        String fileAlertId = "PR-REV017-FILE-ALERT";
        String fileRestoreId = "PR-REV017-FILE-RESTORE";
        String loginAlertId = "PR-REV017-LOGIN-ALERT";
        String loginBlockId = "PR-REV017-LOGIN-BLOCK";
        tempRules.addAll(List.of(procAlertId, procKillId, fileAlertId, fileRestoreId, loginAlertId, loginBlockId));

        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                procAlertId, "rev017 proc alert", "process", "{\"exe_regex\":\"nc\"}", "[\"alert\"]", 2);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                procKillId, "rev017 proc kill", "process", "{\"exe_regex\":\"xmrig\"}", "[\"kill\",\"alert\"]", 4);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                fileAlertId, "rev017 file alert", "file_integrity", "{\"platforms\":[\"linux\"],\"paths\":[\"/etc/hosts\"]}", "[\"alert\"]", 2);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                fileRestoreId, "rev017 file restore", "file_integrity", "{\"platforms\":[\"linux\"],\"paths\":[\"/etc/sudoers\"]}", "[\"restore\"]", 4);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                loginAlertId, "rev017 login alert", "login", "{\"platforms\":[\"linux\"],\"failure_threshold\":5}", "[\"alert\"]", 2);
        jdbc.update("INSERT INTO t_protect_rule(rule_id,name,type,match,actions,severity,enabled,built_in) VALUES(?,?,?,?,?,?,TRUE,FALSE)",
                loginBlockId, "rev017 login block", "login", "{\"platforms\":[\"linux\"],\"failure_threshold\":3}", "[\"block_ip\"]", 4);

        // 1. Mixed rule_actions reported honestly per rule even when engine strongest action is kill/restore/block_ip.
        String mixedHost = addAgent("rev017-mixed", 1, 1, true);
        var mixedPayload = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var mixedEngines = (Map<String, Object>) mixedPayload.get("engines");
        @SuppressWarnings("unchecked")
        var proc = (Map<String, Object>) mixedEngines.get("process");
        proc.put("active_rule_ids", List.of(procAlertId, procKillId));
        proc.put("rule_actions", Map.of(procAlertId, "alert_only", procKillId, "kill"));
        @SuppressWarnings("unchecked")
        var file = (Map<String, Object>) mixedEngines.get("file_tamper");
        file.put("active_rule_ids", List.of(fileAlertId, fileRestoreId));
        file.put("rule_actions", Map.of(fileAlertId, "alert_only", fileRestoreId, "restore"));
        @SuppressWarnings("unchecked")
        var login = (Map<String, Object>) mixedEngines.get("login");
        login.put("active_rule_ids", List.of(loginAlertId, loginBlockId));
        login.put("rule_actions", Map.of(loginAlertId, "alert_only", loginBlockId, "block_ip"));

        service.heartbeat(mixedHost, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(mixedPayload))
                .build());
        var hMixed = findHost(mixedHost, "all");
        assertNotNull(hMixed);
        assertEquals("effective", findRule(hMixed, procAlertId).get("state"));
        assertEquals("alert_only", findRule(hMixed, procAlertId).get("effective_action"));
        assertEquals("kill", findRule(hMixed, procKillId).get("effective_action"));
        assertEquals("alert_only", findRule(hMixed, fileAlertId).get("effective_action"));
        assertEquals("restore", findRule(hMixed, fileRestoreId).get("effective_action"));
        assertEquals("alert_only", findRule(hMixed, loginAlertId).get("effective_action"));
        assertEquals("block_ip", findRule(hMixed, loginBlockId).get("effective_action"));

        // Outdated version never fabricates expected actions as effective_action.
        String outdatedMixed = addAgent("rev017-outdated", 1, 1, true);
        service.heartbeat(outdatedMixed, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(healthyPayload("v0", "applied", "v0", "", now)))
                .build());
        var hOutdated = findHost(outdatedMixed, "outdated");
        assertNotNull(hOutdated);
        assertEquals("outdated", findRule(hOutdated, procKillId).get("state"));
        assertEquals("none", findRule(hOutdated, procKillId).get("effective_action"));

        // 2. Older multi-rule heartbeat omitting rule_actions cannot copy engine action "kill" to alert_only rules -> "unknown".
        String legacyMulti = addAgent("rev017-no-map", 1, 1, true);
        var noMapPayload = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var noMapProc = (Map<String, Object>) ((Map<String, Object>) noMapPayload.get("engines")).get("process");
        noMapProc.put("action", "kill");
        noMapProc.put("active_rule_ids", List.of(procAlertId, procKillId));
        service.heartbeat(legacyMulti, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(noMapPayload))
                .build());
        var hNoMap = findHost(legacyMulti, "all");
        assertNotNull(hNoMap);
        assertEquals("unknown", findRule(hNoMap, procAlertId).get("effective_action"));
        assertEquals("unknown", findRule(hNoMap, procKillId).get("effective_action"));

        // 3. Linux host with missing auth log sources -> login engine unavailable (NOT effective), overall degraded, issue disclosed.
        String noAuthHost = addAgent("rev018-missing", 1, 1, true);
        var missingPayload = healthyPayload(expected, "applied", expected, "", now);
        @SuppressWarnings("unchecked")
        var missingLogin = (Map<String, Object>) ((Map<String, Object>) missingPayload.get("engines")).get("login");
        missingLogin.put("state", "unavailable");
        missingLogin.put("action", "none");
        missingLogin.put("issue", "auth_log_missing");
        missingLogin.put("coverage_count", 0);
        missingLogin.put("active_rule_ids", List.of(loginAlertId, loginBlockId));

        service.heartbeat(noAuthHost, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(missingPayload))
                .build());
        var hMissing = findHost(noAuthHost, "degraded");
        assertNotNull(hMissing);
        assertEquals("degraded", hMissing.get("overall_state"));
        var engLogin = findEngine(hMissing, "login");
        assertEquals("unavailable", engLogin.get("state"));
        assertEquals(false, engLogin.get("effective"));
        assertEquals("auth_log_missing", engLogin.get("issue"));
        var rLogin = findRule(hMissing, loginBlockId);
        assertEquals("unavailable", rLogin.get("state"));
        assertEquals("none", rLogin.get("effective_action"));
        assertEquals("auth_log_missing", rLogin.get("issue"));

        // 4. REV-018: batch admission refusal -> unavailable + auth_log_delivery_blocked;
        //    partial blockage -> degraded + auth_log_partial_delivery_blocked; recovery -> ready/effective.
        missingLogin.put("state", "unavailable");
        missingLogin.put("action", "none");
        missingLogin.put("issue", "auth_log_delivery_blocked");
        service.heartbeat(noAuthHost, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(missingPayload))
                .build());
        var hBlocked = findHost(noAuthHost, "degraded");
        assertNotNull(hBlocked);
        assertEquals("unavailable", findEngine(hBlocked, "login").get("state"));
        assertEquals(false, findEngine(hBlocked, "login").get("effective"));
        assertEquals("auth_log_delivery_blocked", findEngine(hBlocked, "login").get("issue"));
        assertEquals("auth_log_delivery_blocked", findRule(hBlocked, loginBlockId).get("issue"));

        missingLogin.put("state", "degraded");
        missingLogin.put("action", "block_ip");
        missingLogin.put("issue", "auth_log_partial_delivery_blocked");
        missingLogin.put("coverage_count", 2);
        missingLogin.put("rule_actions", Map.of(loginAlertId, "alert_only", loginBlockId, "block_ip"));
        service.heartbeat(noAuthHost, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(missingPayload))
                .build());
        var hPartial = findHost(noAuthHost, "degraded");
        assertNotNull(hPartial);
        assertEquals("degraded", findEngine(hPartial, "login").get("state"));
        assertEquals(false, findEngine(hPartial, "login").get("effective"));
        assertEquals("auth_log_partial_delivery_blocked", findEngine(hPartial, "login").get("issue"));

        missingLogin.put("state", "ready");
        missingLogin.put("issue", "");
        service.heartbeat(noAuthHost, RptHeartbeat.newBuilder()
                .setProtectionStatusContract(1)
                .setProtectionStatus(JsonUtils.write(missingPayload))
                .build());
        var hRecovered = findHost(noAuthHost, "effective");
        assertNotNull(hRecovered);
        assertEquals("ready", findEngine(hRecovered, "login").get("state"));
        assertEquals(true, findEngine(hRecovered, "login").get("effective"));
        assertEquals("", findEngine(hRecovered, "login").get("issue"));
    }
}
