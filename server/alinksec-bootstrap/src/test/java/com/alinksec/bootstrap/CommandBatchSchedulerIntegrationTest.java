package com.alinksec.bootstrap;

import com.alinksec.common.util.JwtUtil;
import com.alinksec.gateway.AuditFilter;
import com.alinksec.gateway.channel.ClusterCommandDelivery;
import com.alinksec.gateway.channel.ConnectionRegistry;
import com.alinksec.gateway.rest.JwtAuthInterceptor;
import com.alinksec.gateway.rest.JwtSecretHolder;
import com.alinksec.gateway.rest.OpsHealthController;
import com.alinksec.gateway.rest.RestAuditResponseAdvice;
import com.alinksec.gateway.rest.RestExceptionHandler;
import com.alinksec.gateway.rpc.AgentAuthInterceptor;
import com.alinksec.gateway.rpc.AgentChannelImpl;
import com.alinksec.proto.CmdAgentUpgrade;
import com.alinksec.proto.CmdPolicySync;
import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.CmdVirusScan;
import com.alinksec.proto.Command;
import com.alinksec.proto.Report;
import com.alinksec.proto.RptHeartbeat;
import com.alinksec.proto.RptSecurityEvent;
import com.alinksec.service.agent.AgentEntity;
import com.alinksec.service.agent.AgentRepository;
import com.alinksec.service.alert.SecurityEventService;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.cluster.BusinessReadiness;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.metrics.MetricsForwarder;
import com.alinksec.service.notify.NotifyService;
import com.alinksec.service.ops.OpsHealthProperties;
import com.alinksec.service.ops.PlatformHealthService;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.protect.IsolationLeaseService;
import com.alinksec.service.report.ReportDispatcher;
import com.alinksec.service.user.UserService;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import io.grpc.Context;
import io.grpc.stub.StreamObserver;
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
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Dual-DB (SQLite local + PostgreSQL CI) integration tests for BKL-027:
 * unified wave batching, restart recovery, cross-host rate throttling,
 * priority fairness, reconnect backlog bounding and ops observability.
 */
class CommandBatchSchedulerIntegrationTest {

    @TempDir
    Path root;

    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager txManager;
    DatabaseDialect dialect;
    AlinkSecProperties props;
    AgentDownloadTokenService downloadTokens;
    final AtomicLong clockMs = new AtomicLong(1_700_000_000_000L);
    final Clock testClock = new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(clockMs.get()); }
    };

    final List<String> createdAgents = new ArrayList<>();
    final List<Long> createdUsers = new ArrayList<>();
    final List<CommandService> openServices = new ArrayList<>();
    BusinessReadiness readiness;

    @BeforeEach
    void setup() throws Exception {
        boolean pg = "postgres".equals(System.getProperty("alinksec.integration.database"));
        var cfg = new HikariConfig();
        cfg.setJdbcUrl(pg ? System.getenv("ALINKSEC_INTEGRATION_PG_URL") : "jdbc:sqlite:" + root.resolve("batch-scheduler.db"));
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
        props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        props.getServer().setCertDir(root.resolve("certs").toString());
        props.getSignature().setStorageDir(root.resolve("sig").toString());
        props.getPatch().setStorageDir(root.resolve("patch").toString());
        props.getUpgrade().setStorageDir(root.resolve("upgrade").toString());
        Files.createDirectories(root.resolve("certs"));
        dialect = new DatabaseDialect(props);
        downloadTokens = new AgentDownloadTokenService(jdbc, dialect);
    }

    @AfterEach
    void cleanup() {
        for (CommandService svc : openServices) {
            svc.close();
        }
        if (readiness != null) {
            readiness.close();
        }
        if (jdbc != null) {
            for (String agent : createdAgents) {
                jdbc.update("DELETE FROM t_command WHERE agent_id = ?", agent);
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

    private CommandService newCommandService(ConnectionRegistry registry) {
        CommandService svc = new CommandService(
                new CommandRepository(jdbc, dialect),
                registry,
                downloadTokens,
                props,
                List.of(),
                txManager,
                testClock
        );
        openServices.add(svc);
        return svc;
    }

    private StreamObserver<Command> registerAgent(ConnectionRegistry registry, String agentId, Map<String, List<Command>> delivered) {
        createdAgents.add(agentId);
        List<Command> sink = delivered.computeIfAbsent(agentId, k -> new CopyOnWriteArrayList<>());
        StreamObserver<Command> observer = new StreamObserver<>() {
            @Override public void onNext(Command value) { sink.add(value); }
            @Override public void onError(Throwable t) {}
            @Override public void onCompleted() {}
        };
        registry.register(agentId, observer);
        return observer;
    }

    @Test
    void waveSchedulingAndRestartRecoveryResumeAllWavesWithoutDuplicates() throws Exception {
        props.getCommandDispatch().setBatchSize(200);
        props.getCommandDispatch().setBatchIntervalMs(5000L);
        props.getCommandDispatch().setMaxDispatchesPerSecond(500);
        props.getCommandDispatch().setMaxAgentsPerTick(256);
        props.getCommandDispatch().setMaxPerAgentPerTick(8);

        long baseMs = clockMs.get();
        ConnectionRegistry firstRegistry = new ConnectionRegistry();
        CommandService firstCommands = newCommandService(firstRegistry);

        int totalAgents = 520;
        String prefix = "wave-" + UUID.randomUUID().toString().substring(0, 8) + "-";
        List<String> agents = new ArrayList<>(totalAgents);
        for (int i = 0; i < totalAgents; i++) {
            String agent = prefix + String.format("%04d", i);
            agents.add(agent);
            createdAgents.add(agent);
        }

        // Persist 3 waves (200 @ T+0, 200 @ T+5s, 120 @ T+10s) while streams are not yet registered
        // so delivery happens deterministically via the scheduler ticks across restarts.
        String batchId;
        try (var batch = firstCommands.openBatch(agents.size())) {
            assertNotNull(batch);
            assertEquals(3, batch.batchCount());
            batchId = batch.batchId();
            for (String agent : agents) {
                firstCommands.dispatch(agent, Command.newBuilder().setVirusScan(
                        CmdVirusScan.newBuilder().setTaskId("t-wave").setEngine("builtin")), null);
            }
        }

        // Wait briefly for any async wave-0 worker attempt (offline -> stays ST_PENDING)
        Thread.sleep(150);

        Map<String, List<Command>> delivered = new ConcurrentHashMap<>();
        for (String agent : agents) {
            registerAgent(firstRegistry, agent, delivered);
        }
        ClusterCommandDelivery firstScheduler = new ClusterCommandDelivery(firstRegistry, firstCommands, props);
        // 3 ticks cover 520 agents with maxAgentsPerTick=256
        for (int t = 0; t < 4; t++) {
            firstScheduler.deliver();
        }

        assertEquals(200, delivered.values().stream().mapToInt(List::size).sum());
        Integer pendingAfterWave0 = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_command WHERE batch_id = ? AND status = 0", Integer.class, batchId);
        assertEquals(320, pendingAfterWave0);

        // Simulate server restart: close first CommandService, build brand-new Registry + CommandService + Scheduler on same DB.
        firstCommands.close();
        ConnectionRegistry restartedRegistry = new ConnectionRegistry();
        for (String agent : agents) {
            registerAgent(restartedRegistry, agent, delivered);
        }
        CommandService restartedCommands = newCommandService(restartedRegistry);
        ClusterCommandDelivery restartedScheduler = new ClusterCommandDelivery(restartedRegistry, restartedCommands, props);

        // Before T+5000ms, wave 1 must NOT fire
        clockMs.set(baseMs + 4999L);
        for (int t = 0; t < 4; t++) {
            restartedScheduler.deliver();
        }
        assertEquals(200, delivered.values().stream().mapToInt(List::size).sum());

        // At T+5000ms, wave 1 (200 agents) fires cleanly
        clockMs.set(baseMs + 5000L);
        for (int t = 0; t < 4; t++) {
            restartedScheduler.deliver();
        }
        assertEquals(400, delivered.values().stream().mapToInt(List::size).sum());

        // At T+10000ms, wave 2 (remaining 120 agents) fires cleanly
        clockMs.set(baseMs + 10_000L);
        for (int t = 0; t < 4; t++) {
            restartedScheduler.deliver();
        }
        assertEquals(520, delivered.values().stream().mapToInt(List::size).sum());
        for (String agent : agents) {
            assertEquals(1, delivered.get(agent).size(), "Expected exactly 1 command for " + agent);
        }
        Integer remainingPending = jdbc.queryForObject(
                "SELECT COUNT(*) FROM t_command WHERE batch_id = ? AND status = 0", Integer.class, batchId);
        assertEquals(0, remainingPending);
    }

    @Test
    void priorityFairnessBypassesBulkThrottleAndBalancesAgentsRoundRobin() {
        props.getCommandDispatch().setBatchSize(200);
        props.getCommandDispatch().setBatchIntervalMs(5000L);
        props.getCommandDispatch().setMaxDispatchesPerSecond(3);
        props.getCommandDispatch().setMaxPerAgentPerTick(2);
        props.getCommandDispatch().setMaxAgentsPerTick(10);

        ConnectionRegistry registry = new ConnectionRegistry();
        CommandService commands = newCommandService(registry);

        String agentA = "fair-a-" + UUID.randomUUID().toString().substring(0, 8);
        String agentB = "fair-b-" + UUID.randomUUID().toString().substring(0, 8);
        createdAgents.add(agentA);
        createdAgents.add(agentB);

        // Persist mixed commands before registering streams so tick-by-tick order is deterministic.
        for (int i = 0; i < 4; i++) {
            commands.dispatch(agentA, Command.newBuilder().setAgentUpgrade(
                    CmdAgentUpgrade.newBuilder().setVersion("1.0." + i)
                            .setDownloadUrl("https://localhost:8443/api/upgrade/download?packageKey=agent.bin&token=seed")
                            .setExecutionContract(1)), null);
            commands.dispatch(agentB, Command.newBuilder().setVirusScan(
                    CmdVirusScan.newBuilder().setTaskId("scan-" + i).setEngine("builtin")), null);
        }
        commands.dispatchPolicySync(agentA, "v9", "{}", null);
        commands.dispatch(agentA, Command.newBuilder().setProtectAction(
                CmdProtectAction.newBuilder().setAction(CmdProtectAction.Action.KILL_PROCESS).setTarget("1234")), null);

        Map<String, List<Command>> delivered = new ConcurrentHashMap<>();
        StreamObserver<Command> obsA = registerAgent(registry, agentA, delivered);
        registry.upgradeContract(agentA, obsA, 1);
        StreamObserver<Command> obsB = registerAgent(registry, agentB, delivered);
        registry.isolationContract(agentB, obsB, 1);

        ClusterCommandDelivery scheduler = new ClusterCommandDelivery(registry, commands, props);

        // Tick 1: agentA gets maxPerAgentPerTick=2 (PROTECT_ACTION free + POLICY_SYNC 1/3 budget);
        // agentB gets maxPerAgentPerTick=2 (VIRUS_SCAN #0 2/3, VIRUS_SCAN #1 3/3 -> budget now exhausted).
        scheduler.deliver();
        assertEquals(2, delivered.get(agentA).size());
        assertEquals(Command.PayloadCase.PROTECT_ACTION, delivered.get(agentA).get(0).getPayloadCase());
        assertEquals(Command.PayloadCase.POLICY_SYNC, delivered.get(agentA).get(1).getPayloadCase());
        assertEquals(2, delivered.get(agentB).size());
        assertFalse(commands.hasBulkRateBudget());

        // Even while bulk rate budget is exhausted in the SAME second, an urgent PROTECT_ACTION bypasses throttle!
        commands.dispatch(agentB, Command.newBuilder().setProtectAction(
                CmdProtectAction.newBuilder().setAction(CmdProtectAction.Action.ISOLATE_HOST).setIsolationContract(1)), null);
        // Wait briefly for offline/async worker if any; ensure delivery via scheduler critical path.
        scheduler.deliver();
        assertTrue(delivered.get(agentB).stream().anyMatch(c -> c.getPayloadCase() == Command.PayloadCase.PROTECT_ACTION),
                "Critical PROTECT_ACTION must bypass exhausted bulk rate limit");
        // Bulk commands must NOT have been sent during exhausted second.
        assertEquals(2, delivered.get(agentA).size());

        // Advance across seconds and drain remaining bulk commands cleanly.
        for (int s = 1; s <= 5; s++) {
            clockMs.addAndGet(1000L);
            scheduler.deliver();
            scheduler.deliver();
        }
        assertEquals(6, delivered.get(agentA).size());
        assertEquals(5, delivered.get(agentB).size());
    }

    @Test
    void reconnectBacklogIsBoundedAndDoesNotStarveHeartbeatsOrSecurityEvents() {
        props.getCommandDispatch().setReconnectBurstPerAgent(5);
        props.getCommandDispatch().setMaxDispatchesPerSecond(200);
        props.getCommandDispatch().setMaxPerAgentPerTick(10);

        ConnectionRegistry registry = new ConnectionRegistry();
        CommandService commands = newCommandService(registry);

        String agentId = "reconn-" + UUID.randomUUID().toString().substring(0, 8);
        createdAgents.add(agentId);

        // Queue 38 bulk commands and 2 critical commands while agent is offline.
        for (int i = 0; i < 38; i++) {
            commands.dispatch(agentId, Command.newBuilder().setVirusScan(
                    CmdVirusScan.newBuilder().setTaskId("reconn-" + i).setEngine("builtin")), null);
        }
        for (int i = 0; i < 2; i++) {
            commands.dispatch(agentId, Command.newBuilder().setProtectAction(
                    CmdProtectAction.newBuilder().setAction(CmdProtectAction.Action.KILL_PROCESS).setTarget("999" + i)), null);
        }

        AgentRepository agents = mock(AgentRepository.class);
        AgentEntity onlineAgent = mock(AgentEntity.class);
        when(onlineAgent.status()).thenReturn(AgentEntity.STATUS_ONLINE);
        when(agents.findByAgentId(agentId)).thenReturn(Optional.of(onlineAgent));

        ReportDispatcher reportDispatcher = mock(ReportDispatcher.class);
        List<Command> streamOut = new CopyOnWriteArrayList<>();
        @SuppressWarnings("unchecked")
        StreamObserver<Command> observer = new StreamObserver<>() {
            @Override public void onNext(Command value) { streamOut.add(value); }
            @Override public void onError(Throwable t) {}
            @Override public void onCompleted() {}
        };

        var channel = new AgentChannelImpl(reportDispatcher, agents, registry, commands, mock(IsolationLeaseService.class))
                .channel(observer);

        Report heartbeat = Report.newBuilder()
                .setAgentId(agentId)
                .setHeartbeat(RptHeartbeat.newBuilder().setAgentVersion("0.0.4").setPolicyVersion("v1"))
                .build();
        Report securityEvent = Report.newBuilder()
                .setAgentId(agentId)
                .setSecurityEvent(RptSecurityEvent.newBuilder().setRuleId("PR-0010").setType("decoy_tamper"))
                .build();

        Context.current().withValue(AgentAuthInterceptor.AGENT_ID_KEY, agentId).run(() -> {
            channel.onNext(heartbeat);
            channel.onNext(securityEvent);
        });

        // Synchronous reconnect burst is strictly bounded to 5 commands, with both critical commands first.
        assertEquals(5, streamOut.size());
        assertEquals(Command.PayloadCase.PROTECT_ACTION, streamOut.get(0).getPayloadCase());
        assertEquals(Command.PayloadCase.PROTECT_ACTION, streamOut.get(1).getPayloadCase());
        org.mockito.Mockito.verify(reportDispatcher).dispatch(agentId, heartbeat);
        org.mockito.Mockito.verify(reportDispatcher).dispatch(agentId, securityEvent);

        // Subsequent scheduler ticks drain the remaining 35 backlog commands cleanly.
        ClusterCommandDelivery scheduler = new ClusterCommandDelivery(registry, commands, props);
        for (int i = 0; i < 6; i++) {
            scheduler.deliver();
        }
        assertEquals(40, streamOut.size());
    }

    @Test
    void healthExcludesFutureWaveCommandsFromStaleCountAndDispatchEndpointEnforcesAdminRbac() throws Exception {
        props.getCommandDispatch().setBatchSize(2);
        props.getCommandDispatch().setBatchIntervalMs(60_000L);

        ConnectionRegistry registry = new ConnectionRegistry();
        CommandService commands = newCommandService(registry);

        List<String> hosts = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            String host = "obs-" + UUID.randomUUID().toString().substring(0, 8);
            hosts.add(host);
            createdAgents.add(host);
        }

        String batchId;
        try (var batch = commands.openBatch(hosts.size())) {
            assertNotNull(batch);
            batchId = batch.batchId();
            for (String host : hosts) {
                commands.dispatch(host, Command.newBuilder().setVirusScan(
                        CmdVirusScan.newBuilder().setTaskId("obs-scan").setEngine("builtin")), null);
            }
        }

        // Advance clock by 10s with commandStaleSeconds=5:
        // Wave 0 (2 commands, not_before_ms=0, created_at ~ T) or wait: created_at in DB uses wall-clock CURRENT_TIMESTAMP,
        // so test withOpsHealth clock at now + 10s relative to DB created_at:
        // Actually wave 0 has not_before_ms=0, wave 1 (2 cmds) has not_before_ms = base+60s, wave 2 (1 cmd) has base+120s.
        OpsHealthProperties opsProps = new OpsHealthProperties();
        opsProps.setCommandStaleSeconds(5);
        opsProps.setCommandBacklogWarn(3);
        opsProps.setCommandBacklogCrit(10);

        readiness = new BusinessReadiness(pool);
        AuditService auditService = new AuditService(jdbc);
        auditService.setTransactionManager(txManager);
        LibraryProperties libProps = new LibraryProperties();
        libProps.setWorkDir(root.resolve("libraries").toString());
        ClusterProperties clusterProps = new ClusterProperties(dialect);
        clusterProps.setEnabled(false);
        MetricsForwarder metricsForwarder = mock(MetricsForwarder.class);
        when(metricsForwarder.statistics()).thenReturn(Map.of("records", 0L, "dropped", 0L, "failed", 0L));

        PlatformHealthService.DiskProbe okDisk = paths -> List.of(
                new PlatformHealthService.DiskStoreUsage(root.toString(), "test-disk", 10_000_000_000L, 8_000_000_000L, 20, 7629L, "")
        );
        // Set testClock to baseMs + 10_000 (future waves at +60s and +120s are still not due; created_at is wall-clock now so wave 0 is not stale either)
        clockMs.set(1_700_000_010_000L);
        PlatformHealthService healthService = new PlatformHealthService(
                opsProps, jdbc, pool, props, libProps, clusterProps, mock(ClusterRuntime.class),
                readiness, dialect, auditService, new EngineStatusService(jdbc), metricsForwarder,
                new SecurityEventService(jdbc, mock(NotifyService.class), dialect), okDisk, testClock
        );
        healthService.setCommandService(commands);

        @SuppressWarnings("unchecked")
        Map<String, Object> snap = healthService.snapshot();
        @SuppressWarnings("unchecked")
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        Map<String, Object> queueCheck = checks.get("queue");
        assertEquals(0L, ((Number) queueCheck.get("staleCommands")).longValue());
        assertEquals(2L, ((Number) queueCheck.get("pendingReady")).longValue());
        assertEquals(3L, ((Number) queueCheck.get("pendingScheduled")).longValue());
        assertEquals(1L, ((Number) queueCheck.get("activeBatches")).longValue());

        String prom = healthService.prometheusMetrics();
        assertTrue(prom.contains("alinksec_platform_command_pending_ready 2"));
        assertTrue(prom.contains("alinksec_platform_command_pending_scheduled 3"));
        assertTrue(prom.contains("alinksec_platform_command_active_batches 1"));

        String jwtSecret = "0123456789abcdef0123456789abcdef0123456789abcdef";
        JwtSecretHolder secretHolder = new JwtSecretHolder();
        ReflectionTestUtils.setField(secretHolder, "secret", jwtSecret);
        UserService users = new UserService(jdbc, txManager);
        JwtAuthInterceptor authInterceptor = new JwtAuthInterceptor(secretHolder, users);

        OpsHealthController controller = new OpsHealthController(healthService);
        controller.setAuditService(auditService);
        controller.setCommandService(commands);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller)
                .addInterceptors(authInterceptor)
                .setControllerAdvice(new RestExceptionHandler(), new RestAuditResponseAdvice())
                .addFilters(new AuditFilter(auditService))
                .build();

        String adminToken = createUserSessionToken("admin", jwtSecret, users);
        String operatorToken = createUserSessionToken("operator", jwtSecret, users);
        String viewerToken = createUserSessionToken("viewer", jwtSecret, users);

        mvc.perform(get("/api/ops/health/dispatch"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/ops/health/dispatch").header("Authorization", "Bearer " + viewerToken))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/ops/health/dispatch").header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/ops/health/dispatch").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.code").value(0))
                .andExpect(jsonPath("$.data.config.batchSize").value(2))
                .andExpect(jsonPath("$.data.queue.pendingReady").value(2))
                .andExpect(jsonPath("$.data.queue.pendingScheduled").value(3))
                .andExpect(jsonPath("$.data.recentBatches[0].batch_id").value(batchId))
                .andExpect(jsonPath("$.data.recentBatches[0].total").value(5));
    }

    private String createUserSessionToken(String roleName, String secret, UserService users) {
        long roleId = switch (roleName) {
            case "admin" -> 1L;
            case "operator" -> 3L;
            default -> 2L;
        };
        String username = "bkl027-" + roleName + "-" + UUID.randomUUID().toString().substring(0, 8);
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
