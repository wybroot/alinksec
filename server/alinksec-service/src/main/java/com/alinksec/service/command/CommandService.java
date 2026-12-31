package com.alinksec.service.command;

import com.alinksec.proto.Command;
import com.alinksec.proto.CmdPolicySync;
import com.alinksec.proto.CmdSignatureUpdate;
import com.alinksec.proto.CmdVulnFix;
import com.alinksec.proto.FixItem;
import com.alinksec.proto.RptAck;
import com.alinksec.service.download.AgentDownloadTokenService;
import com.alinksec.service.config.AlinkSecProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.Base64;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import jakarta.annotation.PreDestroy;

/**
 * 指令编排（通信协议 §3.1）：
 * 入库 PENDING → 在线则写入 stream 并置 SENT；
 * 30s 未 RECEIVED → 重推（≤3 次）→ 仍无响应置 TIMEOUT。
 */
@Service
public class CommandService {

    private static final Logger log = LoggerFactory.getLogger(CommandService.class);

    private final CommandRepository repository;
    private final CommandSender sender;
    private final AgentDownloadTokenService downloadTokens;
    private final AlinkSecProperties props;
    private final List<CommandLifecycleListener> lifecycleListeners;
    private final TransactionTemplate deliveryTransaction;
    private final Clock clock;
    private final BulkRateLimiter rateLimiter;
    private final ThreadLocal<DispatchBatch> activeBatch = new ThreadLocal<>();
    private final ThreadPoolExecutor deliveryWorker = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(500), runnable -> {
                Thread thread = new Thread(runnable, "command-delivery"); thread.setDaemon(true); return thread;
            });

    @Autowired
    public CommandService(CommandRepository repository, CommandSender sender,
                          AgentDownloadTokenService downloadTokens, AlinkSecProperties props,
                          List<CommandLifecycleListener> lifecycleListeners,
                          PlatformTransactionManager transactionManager) {
        this(repository, sender, downloadTokens, props, lifecycleListeners, transactionManager, Clock.systemUTC());
    }

    public CommandService(CommandRepository repository, CommandSender sender,
                          AgentDownloadTokenService downloadTokens, AlinkSecProperties props,
                          List<CommandLifecycleListener> lifecycleListeners,
                          PlatformTransactionManager transactionManager,
                          Clock clock) {
        this.repository = repository;
        this.sender = sender;
        this.downloadTokens = downloadTokens;
        this.props = props;
        this.lifecycleListeners = lifecycleListeners;
        this.deliveryTransaction = new TransactionTemplate(transactionManager);
        this.deliveryTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.rateLimiter = new BulkRateLimiter(this.clock, () -> this.props.getCommandDispatch().getMaxDispatchesPerSecond());
    }

    private volatile com.alinksec.service.ops.LatencyTelemetryService latencyTelemetry;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setLatencyTelemetry(com.alinksec.service.ops.LatencyTelemetryService latencyTelemetry) {
        this.latencyTelemetry = latencyTelemetry;
    }

    public record BatchSlot(String batchId, int batchIndex, long notBeforeMs) {}

    public static final class DispatchBatch implements AutoCloseable {
        private final String batchId;
        private final int totalTargets;
        private final int batchSize;
        private final long batchIntervalMs;
        private final long baseTimeMs;
        private final ThreadLocal<DispatchBatch> holder;
        private final DispatchBatch previous;
        private final AtomicInteger seq = new AtomicInteger();

        private DispatchBatch(String batchId, int totalTargets, int batchSize, long batchIntervalMs,
                              long baseTimeMs, ThreadLocal<DispatchBatch> holder, DispatchBatch previous) {
            this.batchId = batchId;
            this.totalTargets = Math.max(0, totalTargets);
            this.batchSize = Math.max(1, batchSize);
            this.batchIntervalMs = Math.max(0L, batchIntervalMs);
            this.baseTimeMs = baseTimeMs;
            this.holder = holder;
            this.previous = previous;
        }

        public BatchSlot nextSlot() {
            int idx = seq.getAndIncrement();
            int wave = idx / batchSize;
            long notBeforeMs = wave == 0 ? 0L : baseTimeMs + (long) wave * batchIntervalMs;
            return new BatchSlot(batchId, wave, notBeforeMs);
        }

        public int batchCount() {
            return totalTargets <= 0 ? 0 : (totalTargets + batchSize - 1) / batchSize;
        }

        public String batchId() { return batchId; }
        public int totalTargets() { return totalTargets; }
        public int batchSize() { return batchSize; }
        public long batchIntervalMs() { return batchIntervalMs; }

        @Override
        public void close() {
            if (holder != null) {
                if (previous == null) {
                    holder.remove();
                } else {
                    holder.set(previous);
                }
            }
        }
    }

    private static final class BulkRateLimiter {
        private final Clock clock;
        private final Supplier<Integer> limitSupplier;
        private final AtomicLong throttledTotal = new AtomicLong();
        private long windowSecond = Long.MIN_VALUE;
        private int usedInWindow = 0;

        BulkRateLimiter(Clock clock, Supplier<Integer> limitSupplier) {
            this.clock = clock;
            this.limitSupplier = limitSupplier;
        }

        synchronized boolean tryAcquire() {
            long sec = Math.floorDiv(clock.millis(), 1000L);
            if (sec != windowSecond) {
                windowSecond = sec;
                usedInWindow = 0;
            }
            int limit = Math.max(1, limitSupplier.get());
            if (usedInWindow >= limit) {
                throttledTotal.incrementAndGet();
                return false;
            }
            usedInWindow++;
            return true;
        }

        synchronized boolean hasBudget() {
            long sec = Math.floorDiv(clock.millis(), 1000L);
            if (sec != windowSecond) {
                return true;
            }
            return usedInWindow < Math.max(1, limitSupplier.get());
        }

        synchronized Map<String, Object> snapshot() {
            long sec = Math.floorDiv(clock.millis(), 1000L);
            int used = sec == windowSecond ? usedInWindow : 0;
            return Map.of(
                    "maxPerSecond", Math.max(1, limitSupplier.get()),
                    "usedInCurrentSecond", used,
                    "throttledTotal", throttledTotal.get()
            );
        }

        long throttledTotal() {
            return throttledTotal.get();
        }
    }

    public DispatchBatch newBatch(int totalTargets) {
        var cfg = props.getCommandDispatch();
        String batchId = totalTargets > 1 ? UUID.randomUUID().toString() : null;
        return new DispatchBatch(batchId, totalTargets, cfg.getBatchSize(), cfg.getBatchIntervalMs(), clock.millis(), null, null);
    }

    public DispatchBatch openBatch(int totalTargets) {
        return openBatch(totalTargets, false);
    }

    public DispatchBatch openBatch(int totalTargets, boolean requireBatchId) {
        if (totalTargets <= 0 || (!requireBatchId && totalTargets <= 1)) {
            return null;
        }
        var cfg = props.getCommandDispatch();
        DispatchBatch batch = new DispatchBatch(
                UUID.randomUUID().toString(),
                totalTargets,
                cfg.getBatchSize(),
                cfg.getBatchIntervalMs(),
                clock.millis(),
                activeBatch,
                activeBatch.get()
        );
        activeBatch.set(batch);
        return batch;
    }

    /** Publication, scheduled delivery and heartbeat can race before the next version report. */
    @Transactional
    public String dispatchSignatureUpdate(String agentId, String version, String sha256, Supplier<String> downloadUrl) {
        for (var row : repository.activeSignatureUpdates(agentId)) {
            Command existing;
            try {
                existing = rebuild(row);
            } catch (IllegalStateException | IllegalArgumentException invalid) {
                // A corrupt historical payload cannot prove a matching delivery.
                continue;
            }
            var update = existing.getSignatureUpdate();
            if (existing.hasSignatureUpdate() && version.equals(update.getDbVersion()) && sha256.equals(update.getSha256())) {
                return existing.getCmdId();
            }
        }
        return dispatch(agentId, Command.newBuilder().setSignatureUpdate(CmdSignatureUpdate.newBuilder()
                .setDbVersion(version).setSha256(sha256).setDownloadUrl(downloadUrl.get())), null);
    }

    /**
     * 下发指令。Agent 不在线 → 保持 PENDING（M2 接入 Redis 待推队列后由 gateway 消费补推）。
     */
    @Transactional
    public String dispatch(String agentId, Command.Builder command, Long issuedBy) {
        return dispatchInBatch(activeBatch.get(), agentId, command, issuedBy);
    }

    @Transactional
    public String dispatchInBatch(DispatchBatch batch, String agentId, Command.Builder command, Long issuedBy) {
        if (batch == null && !sender.deferredDelivery() && !TransactionSynchronizationManager.isSynchronizationActive()) {
            Command cmd = persist(agentId, command, issuedBy, null);
            send(agentId, cmd);
            return cmd.getCmdId();
        }
        return dispatchAfterCommitInBatch(batch, agentId, command, issuedBy);
    }

    /** Durable queue in the task transaction; expose it to the Agent only after snapshots commit. */
    @Transactional
    public String dispatchAfterCommit(String agentId, Command.Builder command, Long issuedBy) {
        return dispatchAfterCommitInBatch(activeBatch.get(), agentId, command, issuedBy);
    }

    @Transactional
    public String dispatchAfterCommitInBatch(DispatchBatch batch, String agentId, Command.Builder command, Long issuedBy) {
        BatchSlot slot = batch == null ? new BatchSlot(null, 0, 0L) : batch.nextSlot();
        Command cmd = persist(agentId, command, issuedBy, slot);
        int priority = priorityOf(cmd);
        long effectiveNotBeforeMs = priority <= CommandRepository.PRIORITY_CRITICAL ? 0L : slot.notBeforeMs();
        if (effectiveNotBeforeMs > clock.millis()) {
            return cmd.getCmdId();
        }
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override public void afterCommit() {
                    // Transaction resources are still bound during afterCommit. In SQLite
                    // IMMEDIATE mode even the committed connection holds the next write
                    // transaction until cleanup. A separate worker lets cleanup finish,
                    // and also supports deployments with a single pooled connection.
                    enqueueDelivery(agentId, cmd, priority);
                }
            });
        } else if ((batch != null && batch.totalTargets() > 1) || sender.deferredDelivery()) {
            enqueueDelivery(agentId, cmd, priority);
        } else {
            send(agentId, cmd);
        }
        return cmd.getCmdId();
    }

    private void enqueueDelivery(String agentId, Command command, int priority) {
        try {
            deliveryWorker.execute(() -> {
                try {
                    if (priority > CommandRepository.PRIORITY_CRITICAL && !rateLimiter.tryAcquire()) {
                        return;
                    }
                    deliverInIdentity(agentId, () -> deliverQueued(agentId, command, null, false));
                } catch (RuntimeException failure) {
                    log.warn("已提交指令保留待重推: cmd_id={} agent={}", command.getCmdId(), agentId);
                }
            });
        } catch (RuntimeException failure) {
            log.warn("已提交指令保留待重推: cmd_id={} agent={}", command.getCmdId(), agentId);
        }
    }

    private Boolean deliverInIdentity(String agentId,java.util.function.Supplier<Boolean> action) {
        return sender.deferredDelivery() ? sender.withIdentity(agentId,action,false) : action.get();
    }

    @PreDestroy public void close() { deliveryWorker.shutdownNow(); }

    private Command persist(String agentId, Command.Builder command, Long issuedBy, BatchSlot slot) {
        String cmdId = UUID.randomUUID().toString();
        Command cmd = command.clearRetryReference().setCmdId(cmdId)
                .setIssuedAt(clock.millis())
                .build();
        int priority = priorityOf(cmd);
        String batchId = slot == null ? null : slot.batchId();
        int batchIndex = slot == null ? 0 : slot.batchIndex();
        long notBeforeMs = (slot == null || priority <= CommandRepository.PRIORITY_CRITICAL) ? 0L : slot.notBeforeMs();
        repository.insert(cmdId, agentId, commandType(cmd),
                com.alinksec.common.util.JsonUtils.write(payloadOf(cmd)), issuedBy,
                priority, batchId, batchIndex, notBeforeMs);
        lifecycleListeners.forEach(listener -> listener.onDispatched(agentId, cmd));
        return cmd;
    }

    public static int priorityOf(Command cmd) {
        return switch (cmd.getPayloadCase()) {
            case PROTECT_ACTION, AGENT_CONTROL, VIRUS_ACTION -> CommandRepository.PRIORITY_CRITICAL;
            case POLICY_SYNC, EVIDENCE_COLLECT, COLLECT_NOW -> CommandRepository.PRIORITY_HIGH;
            case VULN_FIX, BASELINE_CHECK, SCAP_SCAN, VULN_SCAN, WINDOWS_UPDATE_SCAN -> CommandRepository.PRIORITY_NORMAL;
            case VIRUS_SCAN, SIGNATURE_UPDATE, AGENT_UPGRADE -> CommandRepository.PRIORITY_BULK;
            default -> CommandRepository.PRIORITY_NORMAL;
        };
    }

    private enum Delivery { SENT, RESOLVED, STALE, UNAVAILABLE }

    // Only the separate delivery transaction may be rolled back. A failed write
    // must never undo the original enqueue or retain unused download tokens.
    private boolean deliverQueued(String agentId, Command cmd, Integer retry, boolean refresh) {
        return Boolean.TRUE.equals(deliveryTransaction.execute(status -> {
            Delivery outcome = send(agentId, cmd, retry, refresh);
            if (outcome == Delivery.STALE || outcome == Delivery.UNAVAILABLE) status.setRollbackOnly();
            return outcome != Delivery.UNAVAILABLE;
        }));
    }

    private void send(String agentId, Command cmd) { send(agentId, cmd, null, false); }

    private Delivery send(String agentId, Command original, Integer retry, boolean refresh) {
        Command cmd = original;
        String cmdId = cmd.getCmdId();
        try {
            for (var listener:lifecycleListeners) cmd=listener.prepareDelivery(agentId,cmd);
            // Keep domain locks before the command row, as in ACK processing.
            int expected = retry == null ? CommandRepository.ST_PENDING : CommandRepository.ST_SENT;
            if (repository.lockForDelivery(cmdId, expected, retry) != 1) return Delivery.STALE;
            // SignatureCommandGuard already signs the selected full and delta URLs.
            if (refresh && (!cmd.hasSignatureUpdate() || cmd.getSignatureUpdate().getDownloadUrl()
                    .equals(original.getSignatureUpdate().getDownloadUrl()))) {
                cmd = refreshDownloadCredentials(agentId, cmd);
            }
        } catch (CommandLifecycleListener.CommandAlreadySatisfiedException satisfied) {
            if (satisfied.succeeded()) {
                if (repository.markDone(cmdId, satisfied.getMessage()) > 0) {
                    notifyTerminal(agentId, cmdId, CommandLifecycleListener.TerminalState.DONE, satisfied.getMessage());
                }
            } else {
                if (repository.markFailed(cmdId, satisfied.getMessage()) > 0) {
                    notifyTerminal(agentId, cmdId, CommandLifecycleListener.TerminalState.FAILED, satisfied.getMessage());
                }
            }
            log.info("指令业务结果已落库，收敛终态并停止重推: cmd={} succeeded={} reason={}",
                    cmdId, satisfied.succeeded(), satisfied.getMessage());
            return Delivery.RESOLVED;
        } catch (IllegalArgumentException | IllegalStateException e) {
            if (repository.markFailed(cmdId,e.getMessage())>0) notifyTerminal(agentId,cmdId,CommandLifecycleListener.TerminalState.FAILED,e.getMessage());
            log.warn("指令执行条件失效，停止派发: cmd={} reason={}",cmdId,e.getMessage());
            return Delivery.RESOLVED;
        }
        if (sender.send(agentId, cmd)) {
            if (retry==null) {
                if (needsRetryReference(cmd)) {
                    // Only the post-guard wire payload has the token, deadline and
                    // delta hints actually seen by the first recipient.
                    repository.markSentWithReference(cmdId, Base64.getEncoder().encodeToString(cmd.toByteArray()));
                } else {
                    repository.markSent(cmdId);
                }
                if (latencyTelemetry != null) {
                    latencyTelemetry.recordCommandDispatched(cmdId);
                }
            } else {
                repository.bumpRetry(cmdId);
            }
            log.debug("指令已下发: cmd_id={} agent={} type={}", cmdId, agentId, commandType(cmd));
            return Delivery.SENT;
        } else {
            log.info("指令挂起待推: cmd_id={} agent={} type={}", cmdId, agentId, commandType(cmd));
            return Delivery.UNAVAILABLE;
        }
    }

    /** 策略版本同步指令（心跳版本不一致时由 HeartbeatService / 规则编辑后触发）；policyJson 为空 = 仅版本同步（M1 兼容） */
    public void dispatchPolicySync(String agentId, String policyVersion, String policyJson) {
        dispatchPolicySync(agentId, policyVersion, policyJson, null);
    }

    /** 策略版本同步指令（保留触发操作人 issuedBy 用于审计追溯） */
    public String dispatchPolicySync(String agentId, String policyVersion, String policyJson, Long issuedBy) {
        return dispatchPolicySyncInBatch(activeBatch.get(), agentId, policyVersion, policyJson, issuedBy);
    }

    /** 批量策略同步指令 */
    public String dispatchPolicySyncInBatch(DispatchBatch batch, String agentId, String policyVersion,
                                            String policyJson, Long issuedBy) {
        return dispatchAfterCommitInBatch(batch, agentId, Command.newBuilder()
                .setPolicySync(CmdPolicySync.newBuilder()
                        .setPolicyVersion(policyVersion)
                        .setPolicyJson(policyJson == null ? "" : policyJson)), issuedBy);
    }

    /** Agent ACK 状态机推进 */
    @Transactional
    public void onAck(String agentId, RptAck ack) {
        if (ack.getCmdId().isBlank()) {
            return;
        }
        lifecycleListeners.forEach(listener -> listener.beforeAck(agentId,ack.getCmdId()));
        int rows = repository.onAck(agentId, ack);
        if (rows == 0) {
            log.debug("ACK 未命中指令行（终态后重复 ACK）: cmd_id={}", ack.getCmdId());
            return;
        }
        if (latencyTelemetry != null) {
            latencyTelemetry.recordCommandAcked(ack.getCmdId());
        }
        if (ack.getStage() == RptAck.Stage.DONE) {
            notifyTerminal(agentId, ack.getCmdId(), CommandLifecycleListener.TerminalState.DONE,
                    ack.getMessage());
        } else if (ack.getStage() == RptAck.Stage.FAILED) {
            notifyTerminal(agentId, ack.getCmdId(), CommandLifecycleListener.TerminalState.FAILED,
                    ack.getMessage());
        }
    }

    /** Bounded lookup for the gateway's current local stream batch. */
    public List<String> pendingAgents(List<String> localAgents) {
        return duePendingAgents(localAgents);
    }

    public List<String> duePendingAgents(List<String> localAgents) {
        return repository.findDuePendingAgents(localAgents, clock.millis());
    }

    public List<String> dueCriticalPendingAgents(List<String> localAgents) {
        return repository.findDueCriticalPendingAgents(localAgents, clock.millis());
    }

    public boolean hasBulkRateBudget() {
        return rateLimiter.hasBudget();
    }

    public long throttledTotal() {
        return rateLimiter.throttledTotal();
    }

    public Map<String, Object> dispatchOverview() {
        long nowMs = clock.millis();
        Map<String, Object> summary = repository.dispatchQueueSummary(nowMs);
        List<Map<String, Object>> batches = repository.recentBatches(20, nowMs);
        var cfg = props.getCommandDispatch();
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("batchSize", cfg.getBatchSize());
        config.put("batchIntervalMs", cfg.getBatchIntervalMs());
        config.put("maxDispatchesPerSecond", cfg.getMaxDispatchesPerSecond());
        config.put("pollIntervalMs", cfg.getPollIntervalMs());
        config.put("reconnectBurstPerAgent", cfg.getReconnectBurstPerAgent());
        config.put("maxPerAgentPerTick", cfg.getMaxPerAgentPerTick());
        config.put("maxAgentsPerTick", cfg.getMaxAgentsPerTick());
        config.put("maxTargetsPerUpgrade", cfg.getMaxTargetsPerUpgrade());

        Map<String, Object> queue = new LinkedHashMap<>();
        queue.put("pendingReady", asLong(summary.get("pending_ready")));
        queue.put("pendingScheduled", asLong(summary.get("pending_scheduled")));
        queue.put("pendingCritical", asLong(summary.get("pending_critical")));
        queue.put("activeBatches", asLong(summary.get("active_batches")));
        queue.put("sentInFlight", asLong(summary.get("sent_in_flight")));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("checkedAt", Instant.ofEpochMilli(nowMs).toString());
        out.put("config", config);
        out.put("queue", queue);
        out.put("rateLimiter", rateLimiter.snapshot());
        out.put("recentBatches", batches);
        return out;
    }

    private static long asLong(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    /** Called on reconnect: bounds burst so heartbeats and security events are never starved. */
    public void deliverPendingOnReconnect(String agentId) {
        deliverPending(agentId, props.getCommandDispatch().getReconnectBurstPerAgent());
    }

    /** Called after stream registration or by the durable pending-command poll. */
    public void deliverPending(String agentId) {
        deliverPending(agentId, sender.deferredDelivery() ? 100 : 1000);
    }

    public void deliverPending(String agentId, int maxCommands) {
        int bound = Math.max(1, Math.min(maxCommands, 1000));
        var pending = repository.findPendingByAgent(agentId, bound, clock.millis());
        for (Map<String, Object> row : pending) {
            if (!Boolean.TRUE.equals(deliverInIdentity(agentId, () -> deliverStored(agentId, row, null)))) return;
        }
    }

    private boolean deliverStored(String agentId, Map<String, Object> row, Integer retry) {
        Command command;
        try {
            command = retry == null ? rebuild(row) : rebuildRetry(row);
        } catch (IllegalStateException e) {
            String cmdId = (String) row.get("cmd_id");
            failDelivery(agentId, cmdId, e.getMessage());
            log.error("Cannot rebuild command: cmd_id={}", cmdId, e);
            return true;
        }
        if (retry == null) {
            int priority = row.get("priority") instanceof Number n ? n.intValue() : priorityOf(command);
            if (priority > CommandRepository.PRIORITY_CRITICAL && !rateLimiter.tryAcquire()) return false;
        }
        return deliverQueued(agentId, command, retry, true);
    }

    /** SENT 超时扫描：10s 一次；重推或置 TIMEOUT */
    @Scheduled(fixedDelay = 10_000, initialDelay = 30_000)
    public void sweepTimeout() {
        List<Map<String, Object>> timedOut = repository.findAckTimedout();
        for (Map<String, Object> row : timedOut) {
            String cmdId = (String) row.get("cmd_id");
            String agentId = (String) row.get("agent_id");
            int retry = ((Number) row.get("retry_count")).intValue();
            if (retry >= CommandRepository.MAX_RETRY) {
                deliveryTransaction.executeWithoutResult(status -> {
                    lifecycleListeners.forEach(listener -> listener.beforeAck(agentId,cmdId));
                    if (repository.markTimeout(cmdId)>0) notifyTerminal(agentId,cmdId,CommandLifecycleListener.TerminalState.TIMEOUT,"指令 ACK 超时");
                });
                continue;
            }
            // A sweep runs on every node. Only the current, heartbeat-ready
            // session owner may rebuild a replay or handle an invalid payload.
            deliverInIdentity(agentId, () -> repository.findByCmdId(cmdId)
                    .map(cmdRow -> deliverStored(agentId, cmdRow, retry)).orElse(false));
        }
    }

    private void failDelivery(String agentId,String cmdId,String reason) {
        deliveryTransaction.executeWithoutResult(status -> {
            lifecycleListeners.forEach(listener -> listener.beforeAck(agentId,cmdId));
            if (repository.markFailed(cmdId,reason)>0) notifyTerminal(agentId,cmdId,CommandLifecycleListener.TerminalState.FAILED,reason);
        });
    }

    private Command rebuild(Map<String, Object> row) {
        String payloadJson = String.valueOf(row.get("payload"));
        String encoded = com.alinksec.common.util.JsonUtils.read(payloadJson)
                .path("command_b64").asText();
        if (encoded.isBlank()) {
            throw new IllegalStateException("command payload does not contain a serialized command");
        }
        try {
            Command command=Command.parseFrom(Base64.getDecoder().decode(encoded));
            String id=String.valueOf(row.get("cmd_id"));
            if (!command.getCmdId().isBlank() && !id.equals(command.getCmdId()))
                throw new IllegalStateException("serialized command identity differs from its durable row");
            return command.toBuilder().clearRetryReference().setCmdId(id).build();
        } catch (Exception e) {
            throw new IllegalStateException("cannot rebuild command " + row.get("cmd_id"), e);
        }
    }

    private static boolean needsRetryReference(Command command) {
        return switch (command.getPayloadCase()) {
            case AGENT_UPGRADE, SIGNATURE_UPDATE, VIRUS_SCAN, VULN_FIX -> true;
            default -> false;
        };
    }

    private Command rebuildRetry(Map<String, Object> row) {
        Command original = rebuild(row);
        if (!needsRetryReference(original)) return original;
        // Older rows have only the queued command. The Agent must match its
        // journal digest before accepting that best available reference.
        var saved = com.alinksec.common.util.JsonUtils.read(String.valueOf(row.get("payload"))).get("first_delivery_b64");
        Command reference = original;
        if (saved != null) {
            if (!saved.isTextual() || saved.asText().isBlank()) throw new IllegalStateException("invalid first delivery");
            try {
                reference = Command.parseFrom(Base64.getDecoder().decode(saved.asText()));
            } catch (IllegalArgumentException | com.google.protobuf.InvalidProtocolBufferException e) {
                throw new IllegalStateException("invalid first delivery", e);
            }
            if (!reference.getCmdId().equals(original.getCmdId()) || reference.getPayloadCase() != original.getPayloadCase()
                    || !reference.getRetryReference().isEmpty()) {
                throw new IllegalStateException("first delivery identity mismatch");
            }
        }
        return original.toBuilder().setRetryReference(reference.toByteString()).build();
    }

    /** Reissue short-lived package credentials when a command is replayed. */
    private Command refreshDownloadCredentials(String agentId, Command command) {
        return switch (command.getPayloadCase()) {
            case AGENT_UPGRADE -> command.toBuilder().setAgentUpgrade(command.getAgentUpgrade().toBuilder()
                    .setDownloadUrl(refreshDownloadUrl(agentId, command.getAgentUpgrade().getDownloadUrl(),
                            "agent-upgrade", "packageKey"))).build();
            case SIGNATURE_UPDATE -> command.toBuilder().setSignatureUpdate(command.getSignatureUpdate().toBuilder()
                    .setDownloadUrl(refreshDownloadUrl(agentId, command.getSignatureUpdate().getDownloadUrl(),
                            "virus-db", "packageKey"))).build();
            // PACKAGE URLs are reissued by the task-bound guard after validating
            // current approval, window, inventory, rule and immutable review.
            case VULN_FIX -> command;
            default -> command;
        };
    }

    private String refreshDownloadUrl(String agentId, String url, String resourceType, String resourceParameter) {
        try {
            URI uri = URI.create(url);
            String resourceKey = UriComponentsBuilder.fromUri(uri).build().getQueryParams().getFirst(resourceParameter);
            if (resourceKey == null || resourceKey.isBlank()) {
                throw new IllegalStateException("download URL has no " + resourceParameter);
            }
            // Query values are still encoded here. Bind fresh credentials to
            // the original key, then encode once for the replayed HTTP query.
            resourceKey = URLDecoder.decode(resourceKey, StandardCharsets.UTF_8);
            return UriComponentsBuilder.fromUriString(downloadBaseUrl(resourceType))
                    .path(uri.getPath())
                    .replaceQueryParam(resourceParameter, URLEncoder.encode(resourceKey, StandardCharsets.UTF_8))
                    .replaceQueryParam("token", downloadTokens.issue(agentId, resourceType, resourceKey))
                    .build(true)
                    .toUriString();
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("invalid download URL", e);
        }
    }

    private String downloadBaseUrl(String resourceType) {
        return switch (resourceType) {
            case "agent-upgrade" -> props.getUpgrade().getDownloadBaseUrl();
            case "virus-db" -> props.getSignature().getDownloadBaseUrl();
            case "patch" -> props.getPatch().getDownloadBaseUrl();
            default -> throw new IllegalArgumentException("unknown download resource type: " + resourceType);
        };
    }

    private String commandType(Command cmd) {
        return switch (cmd.getPayloadCase()) {
            case BASELINE_CHECK -> "baseline_check";
            case SCAP_SCAN -> "scap_scan";
            case EVIDENCE_COLLECT -> "evidence_collect";
            case VULN_SCAN -> "vuln_scan";
            case POLICY_SYNC -> "policy_sync";
            case PROTECT_ACTION -> "protect_action";
            case AGENT_UPGRADE -> "agent_upgrade";
            case COLLECT_NOW -> "collect_now";
            case AGENT_CONTROL -> "agent_control";
            case VIRUS_SCAN -> "virus_scan";
            case VIRUS_ACTION -> "virus_action";
            case SIGNATURE_UPDATE -> "signature_update";
            case VULN_FIX -> "vuln_fix";
            case WINDOWS_UPDATE_SCAN -> "windows_update_scan";
            default -> "unknown";
        };
    }

    private Map<String, Object> payloadOf(Command cmd) {
        return Map.of("command_b64", Base64.getEncoder().encodeToString(cmd.toByteArray()));
    }

    private void notifyTerminal(String agentId, String cmdId,
                                CommandLifecycleListener.TerminalState state, String message) {
        lifecycleListeners.forEach(listener -> listener.onTerminal(agentId, cmdId, state, message));
    }
}
