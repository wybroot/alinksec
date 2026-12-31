package com.alinksec.bootstrap;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.CmdAgentUpgrade;
import com.alinksec.proto.CmdSignatureUpdate;
import com.alinksec.proto.Command;
import com.alinksec.proto.FixItem;
import com.alinksec.proto.FixResultItem;
import com.alinksec.proto.RptAck;
import com.alinksec.proto.RptFixResult;
import com.alinksec.proto.RptVirusResult;
import com.alinksec.service.command.CommandLifecycleListener;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandSender;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.fix.FixResultService;
import com.alinksec.service.fix.FixTaskService;
import com.alinksec.service.fix.PackageRepairCommandGuard;
import com.alinksec.service.fix.PatchRepoService;
import com.alinksec.service.library.LibraryFiles;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.library.SignatureCommandGuard;
import com.alinksec.service.virus.VirusCommandLifecycle;
import com.alinksec.service.virus.VirusResultService;
import com.alinksec.service.virus.VirusTaskService;
import com.fasterxml.jackson.databind.JsonNode;
import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Dual-DB (SQLite local + PostgreSQL CI) regression coverage for REV-020 and REV-023:
 * config fix command binding, 30-min dispatch deadline enforcement, timeout-vs-send races,
 * late execution outcome preservation, and stable retry semantics across volatile fields.
 */
class CommandReliabilityIntegrationTest {

    @TempDir Path root;
    HikariDataSource pool;
    JdbcTemplate jdbc;
    DataSourceTransactionManager manager;
    TransactionTemplate tx;
    AlinkSecProperties props;
    DatabaseDialect dialect;
    AgentDownloadTokenService downloadTokens;
    LibraryFiles libraryFiles;
    PatchRepoService patches;
    PackageRepairCommandGuard repairGuard;
    SignatureCommandGuard signatureGuard;
    VirusResultService virusResults;
    VirusCommandLifecycle virusGuard;
    FixResultService fixResults;

    String prefix;
    String agentId;
    long actorId;
    long templateId;
    long itemId;
    final List<Long> createdFixTasks = new ArrayList<>();
    final List<Long> createdBaselineTasks = new ArrayList<>();
    final List<Long> createdVirusTasks = new ArrayList<>();
    final List<String> createdCmdIds = new ArrayList<>();
    final List<String> createdDbVersions = new ArrayList<>();
    final List<CommandService> openCommandServices = new ArrayList<>();

    static final class RecordingSender implements CommandSender {
        final boolean deferred;
        final AtomicBoolean online = new AtomicBoolean(true);
        final List<Command> sent = new CopyOnWriteArrayList<>();

        RecordingSender(boolean deferred) { this.deferred = deferred; }

        @Override public boolean send(String agentId, Command command) {
            if (!online.get()) return false;
            sent.add(command);
            return true;
        }

        @Override public boolean deferredDelivery() { return deferred; }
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
        cfg.setMaximumPoolSize(pg ? 2 : 1);
        cfg.setMinimumIdle(1);
        pool = new HikariDataSource(cfg);
        if (!pg) new SqliteDatabaseConfiguration.SqliteMigrationBeanPostProcessor().postProcessAfterInitialization(pool, "dataSource");

        jdbc = new JdbcTemplate(pool);
        manager = new DataSourceTransactionManager(pool);
        tx = new TransactionTemplate(manager);

        props = new AlinkSecProperties();
        props.getDatabase().setType(pg ? "postgres" : "sqlite");
        props.getSignature().setStorageDir(root.resolve("sig").toString());
        props.getPatch().setStorageDir(root.resolve("patch").toString());
        props.getUpgrade().setStorageDir(root.resolve("upgrade").toString());
        dialect = new DatabaseDialect(props);

        var libProps = new LibraryProperties();
        libProps.setWorkDir(root.resolve("libwork").toString());
        libraryFiles = new LibraryFiles(libProps, props);
        downloadTokens = new AgentDownloadTokenService(jdbc, dialect);
        patches = new PatchRepoService(jdbc, props, downloadTokens, libraryFiles);
        repairGuard = new PackageRepairCommandGuard(jdbc, patches, dialect);
        signatureGuard = new SignatureCommandGuard(jdbc, downloadTokens, props);
        virusResults = new VirusResultService(jdbc);
        virusGuard = new VirusCommandLifecycle(jdbc, virusResults);
        fixResults = new FixResultService(jdbc);

        prefix = "cmdrel-" + UUID.randomUUID().toString().substring(0, 8);
        agentId = prefix + "-agent";
        jdbc.update("""
                INSERT INTO t_agent(agent_id, hostname, ip, os_type, os_version, status, deleted,
                                    signature_update_contract, virus_execution_contract, virus_db_version)
                VALUES(?, 'RelHost', '192.0.2.88', 1, 'ubuntu 24.04', 1, false, 1, 2, '')
                """, agentId);
        actorId = jdbc.queryForObject("""
                INSERT INTO t_user(username, password_hash, role_id, status)
                VALUES(?, 'unused', (SELECT id FROM t_role WHERE name='admin'), 1) RETURNING id
                """, Long.class, prefix + "-admin");
        templateId = jdbc.queryForObject("""
                INSERT INTO t_baseline_template(code, name, os_type, os_version_pattern, version, enabled)
                VALUES(?, 'CmdReliability Fixture', 1, '.*', '1.0', true) RETURNING id
                """, Long.class, prefix + "-tpl");
        String checkJson = "{\"type\":\"file_line\",\"target\":\"/tmp/rel-test\",\"operator\":\"contains\",\"expected\":\"safe\"}";
        String fixSpecJson = "{\"risk\":\"auto\",\"steps\":[{\"action\":\"file_line_ensure\",\"path\":\"/tmp/rel-test\",\"line\":\"safe\",\"position\":\"append\"}]}";
        itemId = jdbc.queryForObject("""
                INSERT INTO t_baseline_item(template_id, code, name, category, severity, "check", fix_spec, enabled)
                VALUES(?, ?, 'Rel Item', 'auth', 3, ?, ?, true) RETURNING id
                """, Long.class, templateId, prefix + "-item", checkJson, fixSpecJson);
        seedFailedBaselineEvidence();
    }

    @AfterEach void cleanup() {
        for (var cs : openCommandServices) cs.close();
        if (libraryFiles != null) libraryFiles.close();
        if (jdbc != null) {
            for (Long id : createdFixTasks) {
                jdbc.update("DELETE FROM t_agent_download_token WHERE fix_task_id = ?", id);
                jdbc.update("DELETE FROM t_fix_record WHERE task_id = ?", id);
                jdbc.update("DELETE FROM t_fix_task WHERE id = ?", id);
            }
            for (Long id : createdVirusTasks) {
                jdbc.update("DELETE FROM t_virus_task_agent WHERE task_id = ?", id);
                jdbc.update("DELETE FROM t_virus_scan_task WHERE id = ?", id);
            }
            for (Long id : createdBaselineTasks) {
                jdbc.update("DELETE FROM t_baseline_result WHERE task_id = ?", id);
                jdbc.update("DELETE FROM t_baseline_task_item WHERE task_id = ?", id);
                jdbc.update("DELETE FROM t_baseline_task WHERE id = ?", id);
            }
            jdbc.update("DELETE FROM t_command WHERE agent_id = ?", agentId);
            for (String cmdId : createdCmdIds) jdbc.update("DELETE FROM t_command WHERE cmd_id = ?", cmdId);
            for (String ver : createdDbVersions) jdbc.update("DELETE FROM t_virus_db WHERE db_version = ?", ver);
            jdbc.update("DELETE FROM t_agent_download_token WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_baseline_item WHERE id = ?", itemId);
            jdbc.update("DELETE FROM t_baseline_template WHERE id = ?", templateId);
            jdbc.update("DELETE FROM t_agent WHERE agent_id = ?", agentId);
            jdbc.update("DELETE FROM t_user WHERE id = ?", actorId);
        }
        if (pool != null) pool.close();
    }

    private void seedFailedBaselineEvidence() {
        var item = jdbc.queryForMap("""
                SELECT CAST("check" AS TEXT) AS chk, CAST(fix_spec AS TEXT) AS fx
                FROM t_baseline_item WHERE id = ?
                """, itemId);
        long bTask = jdbc.queryForObject("""
                INSERT INTO t_baseline_task(task_no, name, scope, template_ids, status)
                VALUES(?, 'Baseline Evidence', '{}', ?, 2) RETURNING id
                """, Long.class, prefix + "-bt-" + createdBaselineTasks.size(), dialect.encodeLongList(List.of(templateId)));
        createdBaselineTasks.add(bTask);
        jdbc.update("""
                INSERT INTO t_baseline_task_item(task_id, item_id, template_id, code, name, category, severity, "check", fix_spec)
                VALUES(?, ?, ?, ?, 'Rel Item', 'auth', 3, ?, ?)
                """, bTask, itemId, templateId, prefix + "-item", item.get("chk"), item.get("fx"));
        jdbc.update("""
                INSERT INTO t_baseline_result(task_id, agent_id, item_id, passed, actual, message, execution_status)
                VALUES(?, ?, ?, false, 'unsafe', 'failed', 'fail')
                """, bTask, agentId, itemId);
    }

    private CommandService commandService(CommandSender sender) {
        List<CommandLifecycleListener> listeners = List.of(repairGuard, signatureGuard, virusGuard);
        var cs = new CommandService(new CommandRepository(jdbc, dialect), sender, downloadTokens, props, listeners, manager);
        openCommandServices.add(cs);
        return cs;
    }

    private FixTaskService fixTaskService(CommandService commands) {
        return new FixTaskService(jdbc, commands, patches, dialect, manager);
    }

    private long createConfigTask(FixTaskService fixTasks) {
        long taskId = tx.execute(s -> fixTasks.createTask(prefix + "-fx",
                List.of(Map.of("agentId", agentId, "itemId", itemId)), actorId));
        createdFixTasks.add(taskId);
        return taskId;
    }

    private void awaitCondition(java.util.function.BooleanSupplier cond, String message) throws Exception {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!cond.getAsBoolean()) {
            assertTrue(System.nanoTime() < until, message);
            Thread.sleep(15);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void configFixBindsCommandInjectsDeadlineAndAcceptsVerifiedResult(boolean deferredDelivery) throws Exception {
        var sender = new RecordingSender(deferredDelivery);
        var commands = commandService(sender);
        var fixTasks = fixTaskService(commands);

        long taskId = createConfigTask(fixTasks);
        var rec = jdbc.queryForMap("SELECT command_id, status FROM t_fix_record WHERE task_id = ? AND agent_id = ?", taskId, agentId);
        String cmdId = (String) rec.get("command_id");
        assertNotNull(cmdId, "t_fix_record.command_id must be linked in createTask");
        assertEquals(0, ((Number) rec.get("status")).intValue());

        awaitCondition(() -> !sender.sent.isEmpty(), "config fix command not delivered");
        Command delivered = sender.sent.get(0);
        assertEquals(cmdId, delivered.getCmdId());
        assertEquals(FixItem.FixType.CONFIG, delivered.getVulnFix().getFixes(0).getType());
        JsonNode payload = JsonUtils.read(delivered.getVulnFix().getFixes(0).getPayload());
        long deadlineMs = payload.path("dispatch_deadline_unix_ms").asLong(0);
        assertTrue(deadlineMs > Instant.now().toEpochMilli(), "expected future dispatch_deadline_unix_ms");

        // Verified execution result completes both record and task.
        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(taskId))
                .addResults(FixResultItem.newBuilder()
                        .setRefId(String.valueOf(itemId))
                        .setSuccess(true)
                        .setVerified(true)
                        .setLog("ok"))
                .build());
        assertEquals(1, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, taskId));
        assertEquals(2, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, taskId));
    }

    @Test void fixTimeoutDropsFirstDeliveryWithoutLosingQueuedCommand() throws Exception {
        var sender = new RecordingSender(false);
        var tasks = fixTaskService(commandService(sender));
        long task = createConfigTask(tasks);
        String id = jdbc.queryForObject("SELECT command_id FROM t_fix_record WHERE task_id=?", String.class, task);
        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id=?", Integer.class, id)), "fix was not delivered");
        String sql = "SELECT payload FROM t_command WHERE cmd_id=?";
        var before = JsonUtils.read(jdbc.queryForObject(sql, String.class, id));
        assertTrue(before.hasNonNull("first_delivery_b64"));
        jdbc.update("UPDATE t_fix_task SET started_at=? WHERE id=?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), task);
        tasks.sweepTimeout();
        var after = JsonUtils.read(jdbc.queryForObject(sql, String.class, id));
        assertFalse(after.has("first_delivery_b64"));
        assertTrue(before.get("command_b64").equals(after.get("command_b64")));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void expiredConfigFixIsBlockedOnReconnectBothBeforeAndAfterTimeoutSweep(boolean deferredDelivery) {
        var sender = new RecordingSender(deferredDelivery);
        sender.online.set(false);
        var commands = commandService(sender);
        var fixTasks = fixTaskService(commands);

        // Case A: Agent offline > 30 minutes and reconnects BEFORE sweepTimeout() runs.
        long expiredTaskBeforeSweep = createConfigTask(fixTasks);
        String cmdBeforeSweep = jdbc.queryForObject("SELECT command_id FROM t_fix_record WHERE task_id = ?", String.class, expiredTaskBeforeSweep);
        jdbc.update("UPDATE t_fix_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), expiredTaskBeforeSweep);

        sender.online.set(true);
        commands.deliverPending(agentId);

        assertTrue(sender.sent.isEmpty(), "expired queued config command must NOT be sent on reconnect");
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdBeforeSweep));
        assertEquals(5, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, expiredTaskBeforeSweep));
        assertEquals(3, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, expiredTaskBeforeSweep));

        // Case B: sweepTimeout() cancels pending config command + marks task partially failed; reconnect afterwards sends nothing.
        sender.online.set(false);
        long sweptTask = createConfigTask(fixTasks);
        var taskNumbers = jdbc.queryForList("SELECT task_no FROM t_fix_task WHERE id IN (?, ?)",
                String.class, expiredTaskBeforeSweep, sweptTask);
        assertEquals(2, taskNumbers.stream().distinct().count());
        assertTrue(taskNumbers.stream().allMatch(no -> no.matches("FX[0-9]{14}[0-9a-f]{32}")));
        String cmdSwept = jdbc.queryForObject("SELECT command_id FROM t_fix_record WHERE task_id = ?", String.class, sweptTask);
        jdbc.update("UPDATE t_fix_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), sweptTask);

        fixTasks.sweepTimeout();

        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdSwept));
        assertEquals(5, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, sweptTask));
        assertEquals(3, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, sweptTask));
        String failureReason = jdbc.queryForObject("SELECT failure_reason FROM t_fix_task WHERE id = ?", String.class, sweptTask);
        assertFalse(failureReason.contains("已回滚"), "timeout must not claim rollback");

        sender.online.set(true);
        commands.deliverPending(agentId);
        assertTrue(sender.sent.isEmpty(), "swept config command must NOT be sent on reconnect");
    }

    @Test void legacyUnlinkedConfigCommandIsRejectedOnDelivery() {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);

        // Seed a legacy config task whose t_fix_record.command_id remained NULL while t_command is PENDING.
        long legacyTask = jdbc.queryForObject("""
                INSERT INTO t_fix_task(task_no, name, type, scope, targets, status, created_by, started_at)
                VALUES(?, 'Legacy Config', 1, '{}', '[]', 1, ?, CURRENT_TIMESTAMP) RETURNING id
                """, Long.class, prefix + "-legacy", actorId);
        createdFixTasks.add(legacyTask);
        jdbc.update("INSERT INTO t_fix_record(task_id, agent_id, ref_id, ref_type) VALUES(?, ?, ?, 'baseline_item')",
                legacyTask, agentId, String.valueOf(itemId));

        String legacyCmdId = UUID.randomUUID().toString();
        createdCmdIds.add(legacyCmdId);
        Command legacyCmd = Command.newBuilder()
                .setCmdId(legacyCmdId)
                .setVulnFix(com.alinksec.proto.CmdVulnFix.newBuilder()
                        .setTaskId(String.valueOf(legacyTask))
                        .addFixes(FixItem.newBuilder()
                                .setRefId(String.valueOf(itemId))
                                .setType(FixItem.FixType.CONFIG)
                                .setPayload("{\"risk\":\"auto\",\"steps\":[{\"action\":\"file_line_ensure\",\"path\":\"/tmp/x\",\"line\":\"ok\"}]}")))
                .build();
        jdbc.update("INSERT INTO t_command(cmd_id, agent_id, type, payload, status, issued_by) VALUES(?, ?, 'vuln_fix', ?, 0, ?)",
                legacyCmdId, agentId, JsonUtils.write(Map.of("command_b64", Base64.getEncoder().encodeToString(legacyCmd.toByteArray()))), actorId);

        commands.deliverPending(agentId);

        assertTrue(sender.sent.isEmpty(), "legacy unlinked queued config command must NOT be sent");
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, legacyCmdId));
    }

    @Test void timeoutSweepAndReconnectDeliverySerializeWithoutSendingAfterTimeout() throws Exception {
        var sender = new RecordingSender(false);
        sender.online.set(false);
        var commands = commandService(sender);
        var fixTasks = fixTaskService(commands);

        long taskId = createConfigTask(fixTasks);
        String cmdId = jdbc.queryForObject("SELECT command_id FROM t_fix_record WHERE task_id = ?", String.class, taskId);
        jdbc.update("UPDATE t_fix_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), taskId);

        var startGate = new CountDownLatch(1);
        var poolExec = Executors.newFixedThreadPool(2);
        try {
            var fSweep = poolExec.submit(() -> { startGate.await(); fixTasks.sweepTimeout(); return null; });
            var fDeliver = poolExec.submit(() -> { startGate.await(); sender.online.set(true); commands.deliverPending(agentId); return null; });
            startGate.countDown();
            fSweep.get(5, TimeUnit.SECONDS);
            fDeliver.get(5, TimeUnit.SECONDS);
        } finally {
            poolExec.shutdownNow();
        }

        assertTrue(sender.sent.isEmpty(), "racing delivery must not send expired task after or during sweepTimeout");
        assertEquals(CommandRepository.ST_FAILED, jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdId));
        assertEquals(3, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, taskId));
    }

    @Test void lateResultForSentTimedOutConfigFixPreservesOutcomeWhileRejectingUnsentAndPendingForgeries() throws Exception {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);
        var fixTasks = fixTaskService(commands);

        // 1. Reject forged active result for a baseline_item whose command was never sent (ST_PENDING).
        sender.online.set(false);
        long unsentTask = createConfigTask(fixTasks);
        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(unsentTask))
                .addResults(FixResultItem.newBuilder().setRefId(String.valueOf(itemId)).setSuccess(true).setVerified(true).setLog("forged"))
                .build());
        assertEquals(0, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, unsentTask));

        // Unsent command times out: late result MUST STILL be rejected because sent_at IS NULL.
        jdbc.update("UPDATE t_fix_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), unsentTask);
        fixTasks.sweepTimeout();
        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(unsentTask))
                .addResults(FixResultItem.newBuilder().setRefId(String.valueOf(itemId)).setSuccess(true).setVerified(true).setLog("forged-late"))
                .build());
        assertEquals(5, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, unsentTask));

        // 2. Sent command is in-flight when 30-min timeout hits; late actual result MUST be preserved for manual review.
        sender.online.set(true);
        long inFlightTask = createConfigTask(fixTasks);
        String inFlightCmd = jdbc.queryForObject("SELECT command_id FROM t_fix_record WHERE task_id = ?", String.class, inFlightTask);
        awaitCondition(() -> !sender.sent.isEmpty(), "in-flight task command not sent");
        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(
                jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, inFlightCmd)),
                "command status did not transition to ST_SENT");

        jdbc.update("UPDATE t_fix_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofMinutes(31)), inFlightTask);
        fixTasks.sweepTimeout();
        assertEquals(3, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, inFlightTask));
        assertEquals(5, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, inFlightTask));

        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(inFlightTask))
                .addResults(FixResultItem.newBuilder()
                        .setRefId(String.valueOf(itemId))
                        .setSuccess(false)
                        .setRolledBack(true)
                        .setVerified(false)
                        .setRebootRequired(true)
                        .setLog("step 1 failed and rolled back cleanly"))
                .build());

        var record = jdbc.queryForMap("SELECT status, reboot_required, verified, log FROM t_fix_record WHERE task_id = ?", inFlightTask);
        assertEquals(2, ((Number) record.get("status")).intValue());
        assertEquals(1, ((Number) record.get("reboot_required")).intValue());
        assertTrue(String.valueOf(record.get("log")).contains("任务超时后收到已开始执行的实际结果，请人工核对"));
        assertTrue(String.valueOf(record.get("log")).contains("step 1 failed and rolled back cleanly"));
        assertEquals(3, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, inFlightTask));

        // Duplicate late report after record transitioned out of status=5 must be ignored.
        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(inFlightTask))
                .addResults(FixResultItem.newBuilder().setRefId(String.valueOf(itemId)).setSuccess(true).setVerified(true).setLog("duplicate"))
                .build());
        assertEquals(2, jdbc.queryForObject("SELECT status FROM t_fix_record WHERE task_id = ?", Integer.class, inFlightTask));
    }

    @Test void concurrentSignatureTriggersShareOneCommandUntilTerminalOrAbandoned() throws Exception {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);
        String version = prefix + "-release", sha = "a".repeat(64);
        createdDbVersions.add(version);
        jdbc.update("INSERT INTO t_virus_db(db_version,package_key,sha256,hash_count,rule_count) VALUES(?,?,?,1,0)",
                version, version + ".zip", sha);
        var issued = new java.util.concurrent.atomic.AtomicInteger();
        java.util.function.Supplier<String> url = () -> "https://console.example/db?token=" + issued.incrementAndGet();
        var start = new CountDownLatch(1);
        java.util.concurrent.Callable<String> trigger = () -> {
            start.await();
            return tx.execute(s -> commands.dispatchSignatureUpdate(agentId, version, sha, url));
        };
        String first;
        try (var executor = Executors.newFixedThreadPool(2)) {
            var publication = executor.submit(trigger);
            var heartbeat = executor.submit(trigger);
            start.countDown();
            first = publication.get(10, TimeUnit.SECONDS);
            assertEquals(first, heartbeat.get(10, TimeUnit.SECONDS));
        }
        for (int i = 0; i < 100 && sender.sent.isEmpty(); i++) Thread.sleep(20);
        assertEquals(1, sender.sent.size());
        assertEquals(first, trigger.call());
        for (int status : List.of(2, 3)) {
            jdbc.update("UPDATE t_command SET status=?,acked_at=CURRENT_TIMESTAMP WHERE cmd_id=?", status, first);
            assertEquals(first, trigger.call());
        }
        assertEquals(1, issued.get());
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM t_command WHERE agent_id=? AND type='signature_update'",
                Integer.class, agentId));
        jdbc.update("UPDATE t_command SET acked_at=? WHERE cmd_id=?", dialect.timestampBefore(java.time.Duration.ofMinutes(20)), first);
        tx.executeWithoutResult(s -> {
            String retry = commands.dispatchSignatureUpdate(agentId, version, sha, url);
            assertNotEquals(first, retry);
            assertEquals(retry, commands.dispatchSignatureUpdate(agentId, version, sha, url));
            jdbc.update("UPDATE t_command SET status=5 WHERE cmd_id=?", retry);
            String next = commands.dispatchSignatureUpdate(agentId, version, sha, url);
            assertNotEquals(retry, next);
            assertNotEquals(next, commands.dispatchSignatureUpdate(agentId, version, "b".repeat(64), url));
            assertNotEquals(next, commands.dispatchSignatureUpdate(agentId, version + "-new", sha, url));
            s.setRollbackOnly();
        });
    }

    @Test void unavailableTransportDoesNotCommitUnusedCredentialsOrConsumeRetries() {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);
        sender.online.set(false);
        String id = commands.dispatch(agentId, Command.newBuilder().setAgentUpgrade(CmdAgentUpgrade.newBuilder()
                .setVersion("fixture").setExecutionContract(1).setSha256("c".repeat(64))
                .setDownloadUrl("https://127.0.0.1:8443/api/upgrade/download?packageKey=fixture.bin")), actorId);
        createdCmdIds.add(id);
        String issued = "SELECT count(*) FROM t_agent_download_token WHERE agent_id=?";
        String row = "SELECT status, retry_count, payload FROM t_command WHERE cmd_id=?";
        var pending = jdbc.queryForMap(row, id);
        commands.deliverPending(agentId);
        assertEquals(0, jdbc.queryForObject(issued, Integer.class, agentId));
        assertTrue(pending.equals(jdbc.queryForMap(row, id)));

        sender.online.set(true);
        commands.deliverPending(agentId);
        assertEquals(1, sender.sent.size());
        assertEquals(1, jdbc.queryForObject(issued, Integer.class, agentId));
        jdbc.update("UPDATE t_command SET sent_at=? WHERE cmd_id=?", dialect.timestampBefore(java.time.Duration.ofSeconds(45)), id);
        var sent = jdbc.queryForMap(row, id);
        sender.online.set(false);
        commands.sweepTimeout();
        assertEquals(1, jdbc.queryForObject(issued, Integer.class, agentId));
        assertTrue(sent.equals(jdbc.queryForMap(row, id)));

        sender.online.set(true);
        commands.sweepTimeout();
        assertEquals(2, sender.sent.size());
        assertEquals(2, jdbc.queryForObject(issued, Integer.class, agentId));
        assertTrue(sender.sent.getFirst().toByteString().equals(sender.sent.getLast().getRetryReference()));
        assertEquals(1, jdbc.queryForObject("SELECT retry_count FROM t_command WHERE cmd_id=?", Integer.class, id));
    }

    @Test void serverRetriesRefreshVolatileDeliveryFieldsWhileKeepingCommandIdentityStable() throws Exception {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);

        // Prepare latest signature DB release with delta hints.
        String baseVer = prefix + "-v1";
        String targetVer = prefix + "-v2";
        createdDbVersions.add(targetVer);
        String pkgSha = "a".repeat(64);
        String contentSha = "b".repeat(64);
        String deltaSha = "c".repeat(64);
        String baseContentSha = "d".repeat(64);
        jdbc.update("UPDATE t_agent SET virus_db_version = ? WHERE agent_id = ?", baseVer, agentId);
        jdbc.update("""
                INSERT INTO t_virus_db(db_version, package_key, sha256, content_sha256,
                                       delta_key, delta_base_version, delta_sha256, delta_base_content_sha256,
                                       hash_count, rule_count)
                VALUES(?, 'sig-v2.pkg', ?, ?, 'sig-v1-v2.delta', ?, ?, ?, 10, 0)
                """, targetVer, pkgSha, contentSha, baseVer, deltaSha, baseContentSha);

        // 1. SignatureUpdate: first send carries delta fields + token1; heartbeat updates db_version; retry drops delta fields + issues token2.
        String sigCmdId = commands.dispatch(agentId, Command.newBuilder().setSignatureUpdate(
                CmdSignatureUpdate.newBuilder()
                        .setDbVersion(targetVer)
                        .setSha256(pkgSha)
                        .setDownloadUrl("https://console.example:9443/api/virus/db/download?packageKey=sig-v2.pkg")), actorId);
        createdCmdIds.add(sigCmdId);

        // 2. AgentUpgrade: retry reissues token while keeping version, sha256, packageKey.
        String upgCmdId = commands.dispatch(agentId, Command.newBuilder().setAgentUpgrade(
                CmdAgentUpgrade.newBuilder()
                        .setVersion("0.0.5")
                        .setExecutionContract(1)
                        .setSha256("e".repeat(64))
                        .setDownloadUrl("https://console.example:9443/api/agent-upgrade/download?packageKey=agent-linux-amd64&token=seed")), actorId);
        createdCmdIds.add(upgCmdId);

        // 3. VirusScan: retry shrinks time_limit_sec while immutable scan target stays constant.
        var vscanService = new VirusTaskService(jdbc, commands, dialect);
        long vTaskId = tx.execute(s -> vscanService.createTask(prefix + "-vs", List.of(agentId), 3, List.of("/tmp/target"), actorId));
        createdVirusTasks.add(vTaskId);

        awaitCondition(() -> sender.sent.size() >= 3, "initial 3 commands not sent");
        awaitCondition(() -> Integer.valueOf(3).equals(jdbc.queryForObject(
                "SELECT count(*) FROM t_command WHERE agent_id = ? AND status = 1", Integer.class, agentId)),
                "initial 3 commands did not reach ST_SENT");

        String tokenCount = "SELECT count(*) FROM t_agent_download_token WHERE agent_id=? AND resource_type='virus-db'";
        assertEquals(2, jdbc.queryForObject(tokenCount, Integer.class, agentId), "full and delta");

        // Simulate heartbeat updating virus_db_version after signature DONE ACK loss, and age sent_at > 30s to trigger retry.
        jdbc.update("UPDATE t_agent SET virus_db_version = ? WHERE agent_id = ?", targetVer, agentId);
        jdbc.update("UPDATE t_virus_scan_task SET started_at = ? WHERE id = ?", dialect.timestampBefore(java.time.Duration.ofSeconds(45)), vTaskId);
        jdbc.update("UPDATE t_command SET sent_at = ? WHERE agent_id = ? AND status = 1", dialect.timestampBefore(java.time.Duration.ofSeconds(45)), agentId);

        Thread.sleep(1100);
        int beforeRetry = sender.sent.size();
        commands.sweepTimeout();
        awaitCondition(() -> sender.sent.size() >= beforeRetry + 3, "retried commands not sent");

        assertEquals(3, jdbc.queryForObject(tokenCount, Integer.class, agentId), "only one additional full URL");
        List<Command> sigs = sender.sent.stream().filter(c -> c.getCmdId().equals(sigCmdId)).toList();
        assertEquals(2, sigs.size());
        assertFalse(sigs.get(0).getSignatureUpdate().getDeltaUrl().isBlank());
        assertTrue(sigs.get(1).getSignatureUpdate().getDeltaUrl().isBlank(), "retry after heartbeat should drop delta hints");
        assertEquals(query(sigs.get(0).getSignatureUpdate().getDownloadUrl()).get("packageKey"),
                query(sigs.get(1).getSignatureUpdate().getDownloadUrl()).get("packageKey"));
        assertNotEquals(query(sigs.get(0).getSignatureUpdate().getDownloadUrl()).get("token"),
                query(sigs.get(1).getSignatureUpdate().getDownloadUrl()).get("token"));

        List<Command> upgs = sender.sent.stream().filter(c -> c.getCmdId().equals(upgCmdId)).toList();
        assertEquals(2, upgs.size());
        assertEquals(upgs.get(0).getAgentUpgrade().getSha256(), upgs.get(1).getAgentUpgrade().getSha256());
        assertEquals(query(upgs.get(0).getAgentUpgrade().getDownloadUrl()).get("packageKey"),
                query(upgs.get(1).getAgentUpgrade().getDownloadUrl()).get("packageKey"));
        assertNotEquals(query(upgs.get(0).getAgentUpgrade().getDownloadUrl()).get("token"),
                query(upgs.get(1).getAgentUpgrade().getDownloadUrl()).get("token"));

        List<Command> vscans = sender.sent.stream().filter(Command::hasVirusScan).toList();
        assertEquals(2, vscans.size());
        assertTrue(vscans.get(1).getVirusScan().getTimeLimitSec() < vscans.get(0).getVirusScan().getTimeLimitSec(),
                "virus scan retry should decrement time_limit_sec while preserving cmd_id");
        assertEquals(vscans.get(0).getCmdId(), vscans.get(1).getCmdId());
        assertEquals(vscans.get(0).getVirusScan().getPathsList(), vscans.get(1).getVirusScan().getPathsList());

        jdbc.update("UPDATE t_command SET sent_at = ? WHERE agent_id = ? AND status = 1",
                dialect.timestampBefore(java.time.Duration.ofSeconds(45)), agentId);
        commands.sweepTimeout();
        for (Command first : List.of(sigs.getFirst(), upgs.getFirst(), vscans.getFirst())) {
            assertTrue(first.getRetryReference().isEmpty());
            var deliveries = sender.sent.stream().filter(c -> c.getCmdId().equals(first.getCmdId())).toList();
            assertEquals(3, deliveries.size());
            for (Command retry : deliveries.subList(1, 3)) {
                assertTrue(first.toByteString().equals(retry.getRetryReference()),
                        "retry must reference the exact first delivery after guards, even across multiple retries");
            }
            commands.onAck(agentId, RptAck.newBuilder().setCmdId(first.getCmdId()).setStage(RptAck.Stage.RECEIVED).build());
            var payload = JsonUtils.read(jdbc.queryForObject("SELECT payload FROM t_command WHERE cmd_id = ?",
                    String.class, first.getCmdId()));
            assertFalse(payload.has("first_delivery_b64"));
            assertTrue(payload.hasNonNull("command_b64"));
        }
    }

    @Test void businessResultCommittedBeforeFinalAckConvergesCommandToDoneForConfigFixAndVirusScan() throws Exception {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);
        var fixTasks = fixTaskService(commands);

        // 1. Config fix: Agent reports verified success result while command is still SENT (ACK delayed/lost)
        long fixTaskId = createConfigTask(fixTasks);
        String fixCmdId = jdbc.queryForObject(
                "SELECT command_id FROM t_fix_record WHERE task_id = ? AND agent_id = ?",
                String.class, fixTaskId, agentId);
        awaitCondition(() -> sender.sent.stream().anyMatch(c -> c.getCmdId().equals(fixCmdId)), "config fix not sent");
        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(
                jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, fixCmdId)),
                "config fix command did not reach SENT");

        fixResults.onResult(agentId, RptFixResult.newBuilder()
                .setTaskId(String.valueOf(fixTaskId))
                .addResults(FixResultItem.newBuilder()
                        .setRefId(String.valueOf(itemId))
                        .setSuccess(true)
                        .setVerified(true)
                        .setLog("applied and verified"))
                .build());
        assertEquals(2, jdbc.queryForObject("SELECT status FROM t_fix_task WHERE id = ?", Integer.class, fixTaskId));

        // Trigger timeout sweep before DONE ACK arrives: command must converge to DONE (not FAILED) with 0 extra sends
        jdbc.update("UPDATE t_command SET sent_at = ? WHERE cmd_id = ?",
                dialect.timestampBefore(java.time.Duration.ofSeconds(45)), fixCmdId);
        int sendsBeforeFixSweep = sender.sent.size();
        commands.sweepTimeout();
        assertEquals(sendsBeforeFixSweep, sender.sent.size(), "already-completed config fix must not be re-dispatched");
        assertEquals(CommandRepository.ST_DONE, jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, fixCmdId));

        // Late DONE ACK is idempotent and keeps command DONE
        commands.onAck(agentId, RptAck.newBuilder().setCmdId(fixCmdId).setStage(RptAck.Stage.DONE).setMessage("ok").build());
        assertEquals(CommandRepository.ST_DONE, jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, fixCmdId));

        // 2. Virus scan: Agent commits scan result while command is still SENT (ACK delayed/lost)
        String dbVer = prefix + "-scan-v1";
        createdDbVersions.add(dbVer);
        jdbc.update("""
                INSERT INTO t_virus_db(db_version, package_key, sha256, content_sha256, hash_count, rule_count)
                VALUES(?, 'scan-v1.pkg', ?, ?, 5, 0)
                """, dbVer, "a".repeat(64), "b".repeat(64));
        var vscanService = new VirusTaskService(jdbc, commands, dialect);
        long vTaskId = tx.execute(s -> vscanService.createTask(prefix + "-vs-conv", List.of(agentId), 3, List.of("/tmp/clean"), actorId));
        createdVirusTasks.add(vTaskId);
        String scanCmdId = jdbc.queryForObject(
                "SELECT command_id FROM t_virus_task_agent WHERE task_id = ? AND agent_id = ?",
                String.class, vTaskId, agentId);
        awaitCondition(() -> sender.sent.stream().anyMatch(c -> c.getCmdId().equals(scanCmdId)), "virus scan not sent");
        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(
                jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, scanCmdId)),
                "virus scan command did not reach SENT");

        virusResults.onResult(agentId, RptVirusResult.newBuilder()
                .setTaskId(String.valueOf(vTaskId))
                .setExecutionContract(2)
                .setMode(RptVirusResult.Mode.CUSTOM)
                .setScanEngine("builtin")
                .setDbVersion(dbVer)
                .setStatus(RptVirusResult.Status.COMPLETE)
                .setFilesSeen(1)
                .setFilesScanned(1)
                .setDurationMs(120)
                .setCoverage("complete")
                .build());
        assertEquals(2, jdbc.queryForObject("SELECT status FROM t_virus_scan_task WHERE id = ?", Integer.class, vTaskId));

        jdbc.update("UPDATE t_command SET sent_at = ? WHERE cmd_id = ?",
                dialect.timestampBefore(java.time.Duration.ofSeconds(45)), scanCmdId);
        int sendsBeforeScanSweep = sender.sent.size();
        commands.sweepTimeout();
        assertEquals(sendsBeforeScanSweep, sender.sent.size(), "already-completed virus scan must not be re-dispatched");
        assertEquals(CommandRepository.ST_DONE, jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, scanCmdId));
    }

    @Test void lateTerminalAckAfterTimeoutPreservesTimeoutHistoryAndRecordsLateOutcomeOnce() throws Exception {
        var sender = new RecordingSender(false);
        var commands = commandService(sender);

        String cmdId = commands.dispatch(agentId, Command.newBuilder().setCollectNow(
                com.alinksec.proto.CmdCollectNow.newBuilder()), actorId);
        createdCmdIds.add(cmdId);
        awaitCondition(() -> Integer.valueOf(CommandRepository.ST_SENT).equals(
                jdbc.queryForObject("SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdId)),
                "collect_now did not reach SENT");

        // Exhaust retries and let sweepTimeout transition to ST_TIMEOUT
        jdbc.update("UPDATE t_command SET retry_count = ?, sent_at = ? WHERE cmd_id = ?",
                CommandRepository.MAX_RETRY, dialect.timestampBefore(java.time.Duration.ofSeconds(45)), cmdId);
        commands.sweepTimeout();
        assertEquals(CommandRepository.ST_TIMEOUT, jdbc.queryForObject(
                "SELECT status FROM t_command WHERE cmd_id = ?", Integer.class, cmdId));

        // Late DONE ACK arrives after TIMEOUT: preserve status=TIMEOUT & reason=ack-timeout AND record late_ack
        commands.onAck(agentId, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.DONE).setCode(0).setMessage("disk collected late").build());
        var row1 = jdbc.queryForMap("SELECT status, result FROM t_command WHERE cmd_id = ?", cmdId);
        assertEquals(CommandRepository.ST_TIMEOUT, ((Number) row1.get("status")).intValue());
        JsonNode res1 = JsonUtils.read(String.valueOf(row1.get("result")));
        assertEquals("ack-timeout", res1.path("reason").asText());
        assertTrue(res1.path("timed_out").asBoolean());
        assertEquals("DONE", res1.path("late_ack").path("stage").asText());
        assertEquals(0, res1.path("late_ack").path("code").asInt());
        assertEquals("disk collected late", res1.path("late_ack").path("message").asText());
        assertFalse(res1.path("late_ack").path("received_at").asText().isBlank());
        String firstReceivedAt = res1.path("late_ack").path("received_at").asText();

        // Duplicate late ACK must not overwrite first recorded late_ack
        commands.onAck(agentId, RptAck.newBuilder().setCmdId(cmdId).setStage(RptAck.Stage.FAILED).setCode(9).setMessage("duplicate").build());
        JsonNode res2 = JsonUtils.read(String.valueOf(
                jdbc.queryForObject("SELECT result FROM t_command WHERE cmd_id = ?", String.class, cmdId)));
        assertEquals("DONE", res2.path("late_ack").path("stage").asText());
        assertEquals(firstReceivedAt, res2.path("late_ack").path("received_at").asText());
    }

    private static Map<String, String> query(String url) {
        Map<String, String> q = new HashMap<>();
        String raw = URI.create(url).getRawQuery();
        if (raw == null) return q;
        for (String pair : raw.split("&")) {
            String[] p = pair.split("=", 2);
            q.put(p[0], p.length > 1 ? URLDecoder.decode(p[1], StandardCharsets.UTF_8) : "");
        }
        return q;
    }
}
