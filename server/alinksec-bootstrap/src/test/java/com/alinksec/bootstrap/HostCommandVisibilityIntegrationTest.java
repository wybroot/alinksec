package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.Command;
import com.alinksec.proto.RptAck;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandSender;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.fix.PatchRepoService;
import com.alinksec.service.library.LibraryFiles;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.query.AlertQueryService;
import com.alinksec.service.query.BaselineQueryService;
import com.alinksec.service.query.FixQueryService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.upgrade.UpgradeService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;

import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * Dual-DB (SQLite + PostgreSQL CI) integration verification for:
 * - REV-022 / BKL-010 / BKL-020 / BKL-045: host detail policy/signature/resource/protect-action visibility
 * - BKL-026: config fix command stage progression, timeout-before-vs-after dispatch, late-success indicator
 * - BKL-032: upgrade batch summary and per-host outcome classification
 */
class HostCommandVisibilityIntegrationTest {

    @TempDir Path root;
    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager manager;
    AlinkSecProperties props;
    DatabaseDialect dialect;
    CommandRepository commandRepository;
    CommandService commands;
    HostQueryService hostQueryService;
    ProtectRuleService protectRuleService;
    FixQueryService fixQueryService;
    UpgradeService upgradeService;

    String prefix;
    long uid;
    final List<String> createdAgents = new CopyOnWriteArrayList<>();

    @BeforeEach void setup() {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("db.sqlite"));
        if (pg) {
            cfg.setUsername(System.getenv("ALINKSEC_INTEGRATION_PG_USER"));
            cfg.setPassword(System.getenv("ALINKSEC_INTEGRATION_PG_PASSWORD"));
        } else {
            cfg.addDataSourceProperty("transaction_mode", "IMMEDIATE");
            cfg.addDataSourceProperty("busy_timeout", 10000);
            cfg.addDataSourceProperty("foreign_keys", true);
        }
        cfg.setMaximumPoolSize(1);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);
        if (!pg) {
            new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor()
                    .postProcessAfterInitialization(pool, "dataSource");
        }

        jdbc = new JdbcTemplate(pool);
        manager = new DataSourceTransactionManager(pool);
        props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        props.getUpgrade().setStorageDir(root.resolve("upgrades").toString());
        dialect = new DatabaseDialect(props);
        var downloadTokens = new AgentDownloadTokenService(jdbc, dialect);
        commandRepository = new CommandRepository(jdbc, dialect);
        CommandSender onlineSelectiveSender = (agentId, cmd) -> !agentId.endsWith("-offline");
        commands = new CommandService(commandRepository, onlineSelectiveSender, downloadTokens, props, List.of(), manager);
        hostQueryService = new HostQueryService(jdbc);
        protectRuleService = new ProtectRuleService(jdbc, commands, mock(PolicyStoreService.class));
        fixQueryService = new FixQueryService(jdbc);
        upgradeService = new UpgradeService(jdbc, commands, props, downloadTokens);

        prefix = "vis-" + UUID.randomUUID().toString().substring(0, 8);
        jdbc.update("INSERT INTO t_user (username, password_hash, role_id, status) VALUES (?, 'hash', 1, 1)", prefix + "-admin");
        uid = jdbc.queryForObject("SELECT id FROM t_user WHERE username = ?", Long.class, prefix + "-admin");
    }

    @AfterEach void tearDown() {
        if (commands != null) {
            commands.close();
        }
        if (pool != null) {
            pool.close();
        }
    }

    private String seedAgent(String suffix, int status, String agentVer, String policyVer, String dbVer, int procContract, int upContract) {
        String id = prefix + "-" + suffix;
        createdAgents.add(id);
        jdbc.update("""
                INSERT INTO t_agent (agent_id, hostname, ip, os_type, os_version, arch, agent_version, policy_version,
                                     virus_db_version, process_action_contract, upgrade_contract, status, last_heartbeat, machine_id)
                VALUES (?, ?, '10.0.0.10', 1, 'Ubuntu 24.04', 'amd64', ?, ?, ?, ?, ?, ?, ?, ?)
                """, id, "host-" + suffix, agentVer, policyVer, dbVer, procContract, upContract, status, dialect.timestamp(Instant.now()), id);
        return id;
    }

    @Test void hostDetailExposesPolicySignatureResourceAndProtectActions() {
        String agent = seedAgent("host1", 1, "0.0.4", "v20261219-01", "sig-20261219", 1, 1);
        jdbc.update("INSERT INTO t_host_group (name) VALUES (?)", prefix + "-prod");
        Long groupId = jdbc.queryForObject("SELECT id FROM t_host_group WHERE name = ?", Long.class, prefix + "-prod");
        assertNotNull(groupId);
        jdbc.update("UPDATE t_agent SET group_id = ? WHERE agent_id = ?", groupId, agent);
        jdbc.update("""
                INSERT INTO t_asset_process (agent_id, pid, name, exe, cmdline, username, rss_bytes, create_time_ms)
                VALUES (?, 4321, 'suspect', '/tmp/suspect', '/tmp/suspect --run', 'root', 10485760, 1734500000000)
                """, agent);
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, rule_id, event_type, severity, title, detail, action_taken, status, count)
                VALUES (?, ?, 'agent-resources', 'self_defense', 1, 'Agent 资源自适应', ?, 'background_adjusted', 0, 1)
                """, prefix + "-res", agent,
                JsonUtils.write(Map.of(
                        "factor", 4,
                        "reason", "cpu_high",
                        "sampling_ok", true,
                        "cpu_ready", true,
                        "cpu_percent_single_core", 14.5,
                        "rss_bytes", 80L << 20,
                        "scan_active", true,
                        "queue_stats", Map.of("bytes", 2L << 20, "limitBytes", 256L << 20, "bulkEvicted", 3, "standardEvicted", 0, "criticalEvicted", 0, "capacityRejected", 1),
                        "workdir_usage", Map.of("totalBytes", 48L << 20, "hardLimitBytes", 480L << 20, "freeDiskBytes", 1024L << 20, "budgetRejects", 0),
                        "quarantine_reconcile", Map.of("scanned_objects", 4, "active_objects", 2, "promoted_active", 1, "rolled_back_prepared", 0, "review_required", 1, "corrupt_meta", 0))));
        String sigCmd = prefix + "-sig-cmd";
        commandRepository.insert(sigCmd, agent, "signature_update", "{}", uid);
        commandRepository.markSent(sigCmd);
        commandRepository.onAck(agent, RptAck.newBuilder().setCmdId(sigCmd).setStage(RptAck.Stage.DONE).setMessage("updated to sig-20261219").build());

        String killCmd = protectRuleService.dispatchAction(agent, "kill", "4321", "manual triage", uid,
                1734500000000L, "/tmp/suspect", 120);
        commandRepository.markTimeout(killCmd);
        commandRepository.onAck(agent, RptAck.newBuilder().setCmdId(killCmd).setStage(RptAck.Stage.DONE).setMessage("terminated").build());

        @SuppressWarnings("unchecked")
        var list = (List<Map<String, Object>>) hostQueryService.list(prefix, null, null, groupId, 1, 20).get("list");
        assertEquals(1, list.size());
        assertEquals("v20261219-01", list.get(0).get("policy_version"));
        assertEquals("sig-20261219", list.get(0).get("virus_db_version"));
        assertEquals(prefix + "-prod", list.get(0).get("group_name"));
        assertEquals(1, ((Number) list.get(0).get("process_action_contract")).intValue());
        @SuppressWarnings("unchecked")
        var emptyGroupList = (List<Map<String, Object>>) hostQueryService.list(prefix, null, null, groupId + 99999L, 1, 20).get("list");
        assertEquals(0, emptyGroupList.size());

        var detail = hostQueryService.detail(agent);
        assertEquals("v20261219-01", detail.get("policy_version"));
        assertEquals("sig-20261219", detail.get("virus_db_version"));
        @SuppressWarnings("unchecked")
        var sigUpdate = (Map<String, Object>) detail.get("latest_signature_update");
        assertNotNull(sigUpdate);
        assertEquals(4, ((Number) sigUpdate.get("status")).intValue());

        @SuppressWarnings("unchecked")
        var resource = (Map<String, Object>) detail.get("agent_resource");
        assertNotNull(resource);
        assertEquals(4, ((Number) resource.get("factor")).intValue());
        assertEquals("cpu_high", resource.get("reason"));
        assertEquals(true, resource.get("sampling_ok"));
        @SuppressWarnings("unchecked")
        var queueStats = (Map<String, Object>) resource.get("queue_stats");
        assertNotNull(queueStats);
        assertEquals(2L << 20, ((Number) queueStats.get("bytes")).longValue());
        assertEquals(3L, ((Number) queueStats.get("bulk_evicted")).longValue());
        assertEquals(1L, ((Number) queueStats.get("capacity_rejected")).longValue());
        @SuppressWarnings("unchecked")
        var workdirUsage = (Map<String, Object>) resource.get("workdir_usage");
        assertNotNull(workdirUsage);
        assertEquals(48L << 20, ((Number) workdirUsage.get("total_bytes")).longValue());
        assertEquals(480L << 20, ((Number) workdirUsage.get("hard_limit_bytes")).longValue());
        @SuppressWarnings("unchecked")
        var qr = (Map<String, Object>) resource.get("quarantine_reconcile");
        assertNotNull(qr);
        assertEquals(1, ((Number) qr.get("promoted_active")).intValue());
        assertEquals(1, ((Number) qr.get("review_required")).intValue());

        var actions = protectRuleService.listActions(agent, 10);
        assertEquals(1, actions.size());
        assertEquals(killCmd, actions.get(0).get("cmd_id"));
        assertEquals("KILL_PROCESS", actions.get(0).get("action"));
        assertEquals("4321", actions.get(0).get("target"));
        assertEquals(1734500000000L, ((Number) actions.get(0).get("process_create_time_ms")).longValue());
        assertEquals(prefix + "-admin", actions.get(0).get("operator"));
        assertEquals(6, ((Number) actions.get(0).get("status")).intValue());
        assertNotNull(actions.get(0).get("late_ack"));
        @SuppressWarnings("unchecked")
        var recentActions = (List<Map<String, Object>>) detail.get("recent_protect_actions");
        assertEquals(1, recentActions.size());
        assertEquals("KILL_PROCESS", recentActions.get(0).get("action"));
        assertEquals("4321", recentActions.get(0).get("target"));
    }

    @Test void fixQueryExposesCommandStagesAndLateSuccess() {
        String agent = seedAgent("fix1", 1, "0.0.4", "v1", "sig-1", 1, 1);
        String cmdId = prefix + "-fix-cmd";
        commandRepository.insert(cmdId, agent, "vuln_fix", "{}", uid);
        jdbc.update("INSERT INTO t_fix_task (task_no, name, type, scope, targets, status, created_by) VALUES (?, 'Config Fix', 1, '{}', '[]', 1, ?)",
                prefix + "-FIX-1", uid);
        long taskId = jdbc.queryForObject("SELECT id FROM t_fix_task WHERE task_no = ?", Long.class, prefix + "-FIX-1");
        jdbc.update("INSERT INTO t_fix_record (task_id, agent_id, ref_type, ref_id, status, command_id) VALUES (?, ?, 'baseline_item', '1', 0, ?)",
                taskId, agent, cmdId);

        // Stage 0: PENDING
        var t0 = findTask(prefix + "-FIX-1");
        assertEquals(1, ((Number) t0.get("cmd_pending")).intValue());
        assertEquals(0, ((Number) t0.get("dispatched_records")).intValue());

        // Stage 1: SENT -> Stage 2: RECEIVED -> Stage 3: RUNNING
        commandRepository.markSent(cmdId);
        assertEquals(1, ((Number) findTask(prefix + "-FIX-1").get("cmd_sent")).intValue());
        commandRepository.onAck(agent, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.RECEIVED).build());
        assertEquals(1, ((Number) findTask(prefix + "-FIX-1").get("cmd_received")).intValue());
        commandRepository.onAck(agent, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.RUNNING).build());
        assertEquals(1, ((Number) findTask(prefix + "-FIX-1").get("cmd_running")).intValue());

        // Timeout + late verified success
        jdbc.update("UPDATE t_command SET status = 6 WHERE cmd_id = ?", cmdId);
        jdbc.update("UPDATE t_fix_task SET status = 3 WHERE id = ?", taskId);
        jdbc.update("UPDATE t_fix_record SET status = 1 WHERE task_id = ?", taskId);
        var tLate = findTask(prefix + "-FIX-1");
        assertEquals(1, ((Number) tLate.get("late_ok_records")).intValue());
        @SuppressWarnings("unchecked")
        var records = (List<Map<String, Object>>) fixQueryService.taskRecords(taskId).get("list");
        assertEquals(1, records.size());
        assertEquals(6, ((Number) records.get(0).get("command_status")).intValue());
    }

    @Test void upgradeBatchesClassifyOfflineSucceededRolledBackAndManualFailure() {
        String okHost = seedAgent("up-ok", 1, "0.0.3", "v1", "sig-1", 1, 1);
        String rbHost = seedAgent("up-rb", 1, "0.0.3", "v1", "sig-1", 1, 1);
        String failHost = seedAgent("up-fail", 1, "0.0.3", "v1", "sig-1", 1, 1);
        String offHost = seedAgent("up-offline", 2, "0.0.3", "v1", "sig-1", 1, 1);
        jdbc.update("""
                INSERT INTO t_agent_upgrade_package (version, platform, package_key, sha256, size, notes)
                VALUES (?, 'linux-amd64', ?, ?, 1024, 'test')
                """, prefix + "-0.0.5", prefix + ".bin", "a".repeat(64));
        long pkgId = jdbc.queryForObject("SELECT id FROM t_agent_upgrade_package WHERE version = ?", Long.class, prefix + "-0.0.5");

        var dispatched = upgradeService.dispatch(pkgId, List.of(okHost, rbHost, failHost, offHost), uid);
        assertEquals(4, ((Number) dispatched.get("dispatched")).intValue());
        assertEquals(3, ((Number) dispatched.get("onlineCount")).intValue());
        assertEquals(1, ((Number) dispatched.get("offlineCount")).intValue());
        String batchId = String.valueOf(dispatched.get("batchId"));

        var initialDetail = upgradeService.batchDetail(batchId);
        assertEquals(4, initialDetail.size());
        Map<String, String> cmdByAgent = new LinkedHashMap<>();
        for (var row : initialDetail) {
            cmdByAgent.put(row.get("agent_id").toString(), row.get("cmd_id").toString());
        }
        long deadline = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < deadline) {
            int sentOnline = jdbc.queryForObject(
                    "SELECT count(*) FROM t_command WHERE batch_id = ? AND status = 1 AND agent_id IN (?, ?, ?)",
                    Integer.class, batchId, okHost, rbHost, failHost);
            if (sentOnline == 3) {
                break;
            }
            try {
                Thread.sleep(25);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        commandRepository.onAck(okHost, RptAck.newBuilder().setCmdId(cmdByAgent.get(okHost)).setStage(RptAck.Stage.DONE).setMessage("upgraded").build());
        commandRepository.onAck(rbHost, RptAck.newBuilder().setCmdId(cmdByAgent.get(rbHost)).setStage(RptAck.Stage.FAILED).setCode(1).setMessage("health check failed, rolled back to previous binary").build());
        commandRepository.onAck(failHost, RptAck.newBuilder().setCmdId(cmdByAgent.get(failHost)).setStage(RptAck.Stage.FAILED).setCode(2).setMessage("service manager restart error").build());

        var afterDetail = upgradeService.batchDetail(batchId);
        Map<String, String> outcomeByAgent = new LinkedHashMap<>();
        for (var row : afterDetail) {
            outcomeByAgent.put(row.get("agent_id").toString(), row.get("upgrade_outcome").toString());
        }
        assertEquals("succeeded", outcomeByAgent.get(okHost));
        assertEquals("rolled_back", outcomeByAgent.get(rbHost));
        assertEquals("failed_manual_check", outcomeByAgent.get(failHost));
        assertEquals("pending_offline", outcomeByAgent.get(offHost));

        var batches = upgradeService.batches(20);
        var match = batches.stream().filter(b -> batchId.equals(b.get("batch_id"))).findFirst().orElseThrow();
        assertEquals(4, ((Number) match.get("total")).intValue());
        assertEquals(1, ((Number) match.get("done_count")).intValue());
        assertEquals(2, ((Number) match.get("failed_count")).intValue());
        assertEquals(1, ((Number) match.get("pending_count")).intValue());
        assertTrue(String.valueOf(match.get("target_version")).contains("0.0.5"));
    }

    @Test void hostDetailDistinguishesManualPauseAndConfigIntegrityRecoveryStates() {
        // 1. Legacy/command-only manual pause fallback when no agent-resources event exists yet.
        String legacyPaused = seedAgent("pause-legacy", 1, "0.0.4", "v1", "sig-1", 1, 1);
        var pauseCmd = com.alinksec.proto.Command.newBuilder()
                .setCmdId(prefix + "-pause-legacy")
                .setAgentControl(com.alinksec.proto.CmdAgentControl.newBuilder()
                        .setAction(com.alinksec.proto.CmdAgentControl.Action.PAUSE_COLLECT))
                .build();
        String pausePayload = com.alinksec.common.util.JsonUtils.write(Map.of(
                "command_b64", java.util.Base64.getEncoder().encodeToString(pauseCmd.toByteArray())));
        commandRepository.insert(pauseCmd.getCmdId(), legacyPaused, "agent_control", pausePayload, uid);
        commandRepository.markSent(pauseCmd.getCmdId());
        commandRepository.onAck(legacyPaused, RptAck.newBuilder().setCmdId(pauseCmd.getCmdId()).setStage(RptAck.Stage.DONE).setMessage("collect paused").build());

        @SuppressWarnings("unchecked")
        var legacyRes = (Map<String, Object>) hostQueryService.detail(legacyPaused).get("agent_resource");
        assertNotNull(legacyRes);
        assertEquals(true, legacyRes.get("manual_paused"));

        // 2. Explicit agent-resources event with manual_paused + config_integrity restored vs blocked.
        String agent = seedAgent("cfg-vis", 1, "0.0.4", "v1", "sig-1", 1, 1);
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, event_type, rule_id, severity, title, detail, action_taken, status, count)
                VALUES (?, ?, 'self_defense', 'agent-resources', 1, 'Agent 资源自适应', ?, 'manual_pause_changed', 0, 1)
                """, prefix + "-res-pause", agent,
                JsonUtils.write(Map.of("factor", 2, "reason", "cpu_high", "sampling_ok", true, "manual_paused", true, "rss_bytes", 67108864L)));
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, event_type, rule_id, severity, title, detail, action_taken, status, count)
                VALUES (?, ?, 'self_defense', 'agent-config-integrity', 3, 'Agent 配置防篡改', ?, 'trusted_config_in_use', 0, 1)
                """, prefix + "-cfg-blocked", agent,
                JsonUtils.write(Map.of("file", "agent.yml", "path", "/etc/alinksec/agent.yml",
                        "reason", "content_changed", "action", "trusted_config_in_use", "shadow", "blocked", "time", 1734500001000L)));

        var detail = hostQueryService.detail(agent);
        @SuppressWarnings("unchecked")
        var res = (Map<String, Object>) detail.get("agent_resource");
        assertNotNull(res);
        assertEquals(true, res.get("manual_paused"));
        assertEquals(2, ((Number) res.get("factor")).intValue());

        @SuppressWarnings("unchecked")
        var cfg = (Map<String, Object>) detail.get("config_integrity");
        assertNotNull(cfg);
        assertEquals("agent.yml", cfg.get("file"));
        assertEquals("/etc/alinksec/agent.yml", cfg.get("path"));
        assertEquals("content_changed", cfg.get("reason"));
        assertEquals("blocked", cfg.get("shadow"));
    }

    @Test void hostGroupCrudAssignAndScheduleProtection() {
        String agent = seedAgent("grp-host", 1, "0.0.4", "v1", "sig-1", 1, 1);
        String groupName = prefix + "-core";
        Map<String, Object> created = hostQueryService.createGroup(groupName, "核心生产主机");
        long groupId = ((Number) created.get("id")).longValue();
        assertEquals(groupName, created.get("name"));
        assertEquals("核心生产主机", created.get("description"));
        assertThrows(IllegalArgumentException.class, () -> hostQueryService.createGroup(groupName, "dup"));

        Map<String, Object> assigned = hostQueryService.assignHostGroup(agent, groupId);
        assertEquals(groupId, ((Number) assigned.get("group_id")).longValue());
        assertEquals(groupName, assigned.get("group_name"));
        assertEquals(groupName, hostQueryService.detail(agent).get("group_name"));

        // Report schedule referencing this group blocks deletion until cleared.
        String schedId = prefix + "-sched";
        jdbc.update("""
                INSERT INTO t_report_schedule (id, title, cadence, days, group_id, enabled, revision, owner_id, next_run, retry_at, failures, last_error)
                VALUES (?, 'weekly', 'weekly', 7, ?, 1, 1, ?, 0, 0, 0, '')
                """, schedId, groupId, uid);
        assertThrows(IllegalArgumentException.class, () -> hostQueryService.deleteGroup(groupId));

        jdbc.update("DELETE FROM t_report_schedule WHERE id = ?", schedId);
        Map<String, Object> deleted = hostQueryService.deleteGroup(groupId);
        assertEquals(true, deleted.get("deleted"));
        assertEquals(1, ((Number) deleted.get("unassigned_hosts")).intValue());
        assertNull(hostQueryService.detail(agent).get("group_id"));
    }

    @Test void alertAndBaselineQueriesParameterizeInputsAndFilterAlerts() {
        String agent = seedAgent("sqli-host", 1, "0.0.4", "v1", "sig-1", 1, 1);
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, rule_id, event_type, severity, title, detail, action_taken, status, count)
                VALUES (?, ?, 'PR-0001', 'process', 4, 'EDR 挖矿进程 xmrig 命中', '{}', 'kill', 0, 1)
                """, prefix + "-AL-1", agent);
        jdbc.update("""
                INSERT INTO t_alert (alert_no, agent_id, rule_id, event_type, severity, title, detail, action_taken, status, count)
                VALUES (?, ?, 'LG-0001', 'login', 2, 'SSH 登录爆破告警', '{}', 'alert_only', 0, 1)
                """, prefix + "-AL-2", agent);

        var alertQuery = new AlertQueryService(jdbc);
        @SuppressWarnings("unchecked")
        var byKw = (List<Map<String, Object>>) alertQuery.list(null, null, agent, "process", 1, 20, null, "xmrig").get("list");
        assertEquals(1, byKw.size());
        assertEquals(prefix + "-AL-1", byKw.get(0).get("alert_no"));

        // SQL injection attempts must be bound as literal values and return 0 rows.
        @SuppressWarnings("unchecked")
        var sqliAgent = (List<Map<String, Object>>) alertQuery.list(null, null, "' OR '1'='1", null, 1, 20, null, null).get("list");
        assertEquals(0, sqliAgent.size());
        @SuppressWarnings("unchecked")
        var sqliType = (List<Map<String, Object>>) alertQuery.list(null, null, agent, "' OR '1'='1", 1, 20, null, null).get("list");
        assertEquals(0, sqliType.size());

        var baselineQuery = new BaselineQueryService(jdbc, dialect);
        @SuppressWarnings("unchecked")
        var sqliCat = (List<Map<String, Object>>) baselineQuery.templateItems(999999L, "' OR '1'='1", 1).get("list");
        assertEquals(0, sqliCat.size());
        assertEquals(0, baselineQuery.taskAgentItems(999999L, "' OR '1'='1", Boolean.FALSE).size());
    }

    @Test void patchRepoListClampsNegativeOrZeroSizeAndParameterizesPagination() {
        String pkgPrefix = prefix + "-pkg";
        jdbc.update("""
                INSERT INTO t_patch_package (os_type, pkg_name, target_version, repo_type, filename, sha256, size)
                VALUES (1, ?, '1.0', 'deb', ?, ?, 128)
                """, pkgPrefix + "-a", pkgPrefix + "-a.deb", "a".repeat(64));
        jdbc.update("""
                INSERT INTO t_patch_package (os_type, pkg_name, target_version, repo_type, filename, sha256, size)
                VALUES (1, ?, '2.0', 'deb', ?, ?, 256)
                """, pkgPrefix + "-b", pkgPrefix + "-b.deb", "b".repeat(64));

        var patchRepo = new PatchRepoService(jdbc, props, mock(AgentDownloadTokenService.class), mock(LibraryFiles.class));
        @SuppressWarnings("unchecked")
        var clamped = (List<Map<String, Object>>) patchRepo.list(0, -1, 1, pkgPrefix).get("list");
        assertEquals(1, clamped.size(), "size <= 0 must clamp to 1 instead of returning unlimited rows in SQLite");
        assertEquals(2L, ((Number) patchRepo.list(1, 10, 1, pkgPrefix).get("total")).longValue());
        jdbc.update("DELETE FROM t_patch_package WHERE pkg_name LIKE ?", pkgPrefix + "%");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> findTask(String taskNo) {
        var list = (List<Map<String, Object>>) fixQueryService.tasks(1, 20, prefix).get("list");
        return list.stream().filter(r -> taskNo.equals(r.get("task_no"))).findFirst().orElseThrow();
    }
}
