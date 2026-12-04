package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.gateway.rest.ProtectController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.proto.ProcessInfo;
import com.alinksec.proto.RptAck;
import com.alinksec.proto.RptAssetSnapshot;
import com.alinksec.proto.RptHeartbeat;
import com.alinksec.service.agent.AgentRepository;
import com.alinksec.service.alert.SecurityEventService;
import com.alinksec.service.asset.AssetService;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandSender;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.heartbeat.HeartbeatService;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.FileWatchService;
import com.alinksec.service.protect.PolicyStoreService;
import com.alinksec.service.protect.ProcessActionCommandGuard;
import com.alinksec.service.protect.ProtectRuleService;
import com.alinksec.service.protect.ProtectionStatusService;
import com.alinksec.service.protect.WindowsLoginService;
import com.alinksec.service.query.HostQueryService;
import com.alinksec.service.scan.VulnMatchService;
import com.alinksec.service.virus.ClamavService;
import com.alinksec.service.virus.VirusDbService;
import com.alinksec.service.virus.YaraService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Dual-DB (SQLite local + PostgreSQL CI) integration verification for REV-022:
 * process instance identity persistence, contract enforcement, queued expiry & PID-reuse
 * rejection on reconnect, and audit linkage.
 */
class ProcessInstanceKillIntegrationTest {

    @TempDir Path root;
    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager manager;
    AlinkSecProperties props;
    DatabaseDialect dialect;
    AgentDownloadTokenService downloadTokens;
    CommandRepository commandRepository;
    ProcessActionCommandGuard processGuard;
    RecordingSender sender;
    CommandService commands;
    AssetService assetService;
    HostQueryService hostQueryService;
    HeartbeatService heartbeatService;
    ProtectRuleService protectRuleService;
    AuditService auditService;

    String prefix;
    String agentId;
    long uid;

    static final class RecordingSender implements CommandSender {
        final AtomicBoolean online = new AtomicBoolean(true);
        final List<Command> sent = new CopyOnWriteArrayList<>();

        @Override public boolean send(String agentId, Command command) {
            if (!online.get()) return false;
            sent.add(command);
            return true;
        }
    }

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
        if (!pg) new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor().postProcessAfterInitialization(pool, "dataSource");

        jdbc = new JdbcTemplate(pool);
        manager = new DataSourceTransactionManager(pool);
        props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        dialect = new DatabaseDialect(props);
        downloadTokens = new AgentDownloadTokenService(jdbc, dialect);
        commandRepository = new CommandRepository(jdbc, dialect);
        processGuard = new ProcessActionCommandGuard(jdbc);
        sender = new RecordingSender();
        commands = new CommandService(commandRepository, sender, downloadTokens, props, List.of(processGuard), manager);
        assetService = new AssetService(jdbc, new VulnMatchService(jdbc, manager), mock(SecurityEventService.class));
        hostQueryService = new HostQueryService(jdbc);
        var policyStore = mock(PolicyStoreService.class);
        when(policyStore.currentVersion()).thenReturn("v1");
        when(policyStore.contentJson()).thenReturn("{}");
        heartbeatService = new HeartbeatService(
                new AgentRepository(jdbc, dialect), commands, props, policyStore,
                mock(VirusDbService.class), mock(WindowsLoginService.class), mock(FileWatchService.class),
                mock(ClamavService.class), mock(YaraService.class), jdbc);
        protectRuleService = new ProtectRuleService(jdbc, commands, policyStore);
        auditService = new AuditService(jdbc);

        prefix = "rev022-" + UUID.randomUUID().toString().substring(0, 8);
        agentId = prefix + "-agent";
        jdbc.update("""
                INSERT INTO t_agent(agent_id, hostname, ip, os_type, os_version, status, policy_version, deleted, process_action_contract)
                VALUES(?, 'ProcHost', '192.0.2.99', 1, 'ubuntu 24.04', 1, 'v1', false, 0)
                """, agentId);
        uid = jdbc.queryForObject("""
                INSERT INTO t_user(username, password_hash, role_id, status)
                VALUES(?, 'unused', (SELECT id FROM t_role WHERE name='admin'), 1) RETURNING id
                """, Long.class, prefix + "-admin");
    }

    @AfterEach void cleanup() {
        if (commands != null) commands.close();
        if (jdbc != null) {
            jdbc.update("DELETE FROM t_audit_log WHERE uid = ? OR target_id = ?", uid, agentId);
            jdbc.update("DELETE FROM t_command WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_asset_collection_state WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_asset_process WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_user WHERE id = ?", uid);
        }
        if (pool != null) pool.close();
    }

    private void awaitCondition(java.util.function.BooleanSupplier cond, String message) throws Exception {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!cond.getAsBoolean()) {
            assertTrue(System.nanoTime() < until, message);
            Thread.sleep(15);
        }
    }

    @Test void heartbeatAndSnapshotPersistInstanceIdentityAndLegacyAgentIsRejected() throws Exception {
        // Legacy Agent (process_action_contract=0) cannot be targeted by manual KILL_PROCESS.
        assetService.replaceSnapshot(agentId, RptAssetSnapshot.newBuilder()
                .addCollected("processes")
                .addProcesses(ProcessInfo.newBuilder()
                        .setPid(4242)
                        .setName("proc")
                        .setExe("/tmp/evil")
                        .setCreateTimeMs(1700000004242L))
                .build());
        assertThrows(IllegalArgumentException.class,
                () -> protectRuleService.dispatchAction(agentId, "kill", "4242", "manual", uid, 1700000004242L, "/tmp/evil", 60));
        assertTrue(sender.sent.isEmpty());

        // Heartbeat upgrades process_action_contract to 1 and exposes create_time_ms via HostQueryService.
        heartbeatService.onHeartbeat(agentId, RptHeartbeat.newBuilder()
                .setAgentVersion("0.0.4")
                .setPolicyVersion("v1")
                .setProcessActionContract(1)
                .build());
        assertEquals(1, jdbc.queryForObject("SELECT process_action_contract FROM t_agent WHERE agent_id = ?", Integer.class, agentId));
        var rows = hostQueryService.processes(agentId);
        assertEquals(1, rows.size());
        assertEquals(1700000004242L, ((Number) rows.get(0).get("create_time_ms")).longValue());

        // Dispatch via ProtectController with AuditFilter persists audit row & bound command, and duplicate ACK is ignored.
        ProtectController controller = new ProtectController(
                jdbc, protectRuleService, mock(WindowsLoginService.class), mock(FileWatchService.class),
                mock(EngineStatusService.class), mock(ProtectionStatusService.class));
        controller.setAuditService(auditService);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .build();
        String res = mvc.perform(post("/api/protect/actions")
                        .requestAttr("uid", uid)
                        .requestAttr("username", prefix + "-admin")
                        .contentType("application/json")
                        .content("{\"agentId\":\"" + agentId + "\",\"action\":\"kill\",\"target\":\"4242\",\"processCreateTimeMs\":1700000004242,\"reason\":\"malware\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andReturn().getResponse().getContentAsString();
        String cmdId = JsonUtils.read(res).path("data").path("cmdId").asText();

        awaitCondition(() -> sender.sent.size() == 1, "kill command not delivered");
        Command delivered = sender.sent.get(0);
        assertEquals(cmdId, delivered.getCmdId());
        assertEquals(1, delivered.getProtectAction().getProcessActionContract());
        assertEquals(1700000004242L, delivered.getProtectAction().getProcessCreateTimeMs());
        assertEquals("/tmp/evil", delivered.getProtectAction().getProcessExe());
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM t_audit_log WHERE command_id = ? AND business_ok = true", Integer.class, cmdId));

        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(
                jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdId)),
                "command status did not become ST_SENT");
        commands.onAck(agentId, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.DONE).setMessage("killed").build());
        commands.onAck(agentId, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.DONE).setMessage("killed-dup").build());
        commands.deliverPending(agentId);
        assertEquals(1, sender.sent.size(), "completed command must not be re-delivered");
    }

    @Test void queuedExpiredReusedPidAndLegacyCommandsAreBlockedBeforeSendingOnReconnect() {
        heartbeatService.onHeartbeat(agentId, RptHeartbeat.newBuilder()
                .setAgentVersion("0.0.4")
                .setPolicyVersion("v1")
                .setProcessActionContract(1)
                .build());
        assetService.replaceSnapshot(agentId, RptAssetSnapshot.newBuilder()
                .addCollected("processes")
                .addProcesses(ProcessInfo.newBuilder().setPid(4242).setName("evil").setExe("/tmp/evil").setCreateTimeMs(1700000001000L))
                .build());

        // 1. Offline queued command whose PID is later reused by another process (different create_time_ms).
        sender.online.set(false);
        String reusedCmdId = protectRuleService.dispatchAction(agentId, "kill", "4242", "offline", uid, 1700000001000L, "/tmp/evil", 300);
        assetService.replaceSnapshot(agentId, RptAssetSnapshot.newBuilder()
                .addCollected("processes")
                .addProcesses(ProcessInfo.newBuilder().setPid(4242).setName("nginx").setExe("/usr/sbin/nginx").setCreateTimeMs(1700000099999L))
                .build());

        sender.online.set(true);
        commands.deliverPending(agentId);
        assertTrue(sender.sent.isEmpty(), "reused PID kill command must NOT be sent");
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, reusedCmdId));

        // 2. Queued command whose dispatch_deadline_unix_ms already passed.
        String expiredCmdId = UUID.randomUUID().toString();
        Command expiredCmd = Command.newBuilder()
                .setCmdId(expiredCmdId)
                .setProtectAction(CmdProtectAction.newBuilder()
                        .setAction(CmdProtectAction.Action.KILL_PROCESS)
                        .setTarget("4242")
                        .setProcessActionContract(1)
                        .setProcessCreateTimeMs(1700000099999L)
                        .setDispatchDeadlineUnixMs(Instant.now().minusSeconds(5).toEpochMilli()))
                .build();
        jdbc.update("INSERT INTO t_command(cmd_id, agent_id, type, payload, status, issued_by) VALUES(?, ?, 'protect_action', ?, 0, ?)",
                expiredCmdId, agentId, JsonUtils.write(Map.of("command_b64", Base64.getEncoder().encodeToString(expiredCmd.toByteArray()))), uid);

        // 3. Legacy queued command without process_action_contract=1.
        String legacyCmdId = UUID.randomUUID().toString();
        Command legacyCmd = Command.newBuilder()
                .setCmdId(legacyCmdId)
                .setProtectAction(CmdProtectAction.newBuilder()
                        .setAction(CmdProtectAction.Action.KILL_PROCESS)
                        .setTarget("4242"))
                .build();
        jdbc.update("INSERT INTO t_command(cmd_id, agent_id, type, payload, status, issued_by) VALUES(?, ?, 'protect_action', ?, 0, ?)",
                legacyCmdId, agentId, JsonUtils.write(Map.of("command_b64", Base64.getEncoder().encodeToString(legacyCmd.toByteArray()))), uid);

        commands.deliverPending(agentId);
        assertTrue(sender.sent.isEmpty(), "expired and legacy queued kill commands must NOT be sent");
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, expiredCmdId));
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, legacyCmdId));
    }
}
