package com.alinksec.service.command;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.RptAck;
import com.alinksec.service.config.DatabaseDialect;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * t_command 访问层。状态机（通信协议 §3.1）：
 * 0 PENDING → 1 SENT → 2 RECEIVED → 3 RUNNING → 4 DONE / 5 FAILED；6 TIMEOUT。
 */
@Repository
public class CommandRepository {

    /** 指令下发后 30s 未 RECEIVED 则重推，最多 3 次 */
    public static final int ACK_TIMEOUT_SECONDS = 30;
    public static final int MAX_RETRY = 3;

    public static final short ST_PENDING = 0;
    public static final short ST_SENT = 1;
    public static final short ST_RECEIVED = 2;
    public static final short ST_RUNNING = 3;
    public static final short ST_DONE = 4;
    public static final short ST_FAILED = 5;
    public static final short ST_TIMEOUT = 6;

    public static final int PRIORITY_CRITICAL = 10;
    public static final int PRIORITY_HIGH = 30;
    public static final int PRIORITY_NORMAL = 50;
    public static final int PRIORITY_BULK = 70;

    private final JdbcTemplate jdbc;
    private final DatabaseDialect database;

    public CommandRepository(JdbcTemplate jdbc, DatabaseDialect database) {
        this.jdbc = jdbc;
        this.database = database;
    }

    public void insert(String cmdId, String agentId, String type, String payloadJson, Long issuedBy) {
        insert(cmdId, agentId, type, payloadJson, issuedBy, PRIORITY_NORMAL, null, 0, 0L);
    }

    public void insert(String cmdId, String agentId, String type, String payloadJson, Long issuedBy,
                       int priority, String batchId, int batchIndex, long notBeforeMs) {
        jdbc.update("""
                INSERT INTO t_command (cmd_id, agent_id, type, payload, status, issued_by, priority, batch_id, batch_index, not_before_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, cmdId, agentId, type, payloadJson, ST_PENDING, issuedBy, priority, batchId, batchIndex, notBeforeMs);
    }

    /** Serialize lookup and enqueue per host, including across server instances. */
    List<Map<String, Object>> activeSignatureUpdates(String agentId) {
        // SQLite uses IMMEDIATE write transactions. PostgreSQL needs the host row lock
        // even when the queue is empty. Heartbeat already holds this same lock.
        if (!database.isSqlite()) {
            jdbc.queryForList("SELECT agent_id FROM t_agent WHERE agent_id=? FOR UPDATE", agentId);
        }
        // Received/running entries may lose their terminal ACK on disconnect.
        // Allow the Agent's 10 minute download deadline plus installation time.
        return jdbc.queryForList("""
                SELECT cmd_id, payload FROM t_command
                WHERE agent_id=? AND type='signature_update'
                  AND (status IN (0,1) OR (status IN (2,3) AND COALESCE(acked_at,sent_at,created_at)>=?))
                ORDER BY id DESC
                """, agentId, database.timestampBefore(Duration.ofMinutes(15)));
    }

    public int markSent(String cmdId) {
        return jdbc.update("UPDATE t_command SET status = ?,sent_at=CURRENT_TIMESTAMP WHERE cmd_id = ? AND status = ?",
                ST_SENT, cmdId, ST_PENDING);
    }

    int markSentWithReference(String cmdId, String encoded) {
        String payload = database.isSqlite()
                ? "json_set(payload, '$.first_delivery_b64', ?)"
                : "jsonb_set(payload, '{first_delivery_b64}', to_jsonb(CAST(? AS text)))";
        return jdbc.update("UPDATE t_command SET payload=" + payload + ", status=?, sent_at=CURRENT_TIMESTAMP WHERE cmd_id=? AND status=?",
                encoded, ST_SENT, cmdId, ST_PENDING);
    }

    // The temporary snapshot can contain short-lived credentials. Drop it as
    // soon as the command leaves SENT, keeping the original queued payload.
    public static String withoutRetryReference(DatabaseDialect database) {
        return database.isSqlite()
                ? "CASE WHEN json_valid(payload) THEN json_remove(payload, '$.first_delivery_b64') ELSE payload END"
                : "CASE WHEN jsonb_typeof(payload)='object' THEN payload - 'first_delivery_b64' ELSE payload END";
    }

    public int bumpRetry(String cmdId) {
        return jdbc.update("""
                UPDATE t_command SET retry_count = retry_count + 1, status = ?,sent_at=CURRENT_TIMESTAMP
                WHERE cmd_id = ? AND status=1
                """, ST_SENT, cmdId);
    }

    /** Row lock plus expected state/retry prevents concurrent delivery of one queue entry. */
    public int lockForDelivery(String cmdId,int expectedStatus,Integer expectedRetry) {
        if (expectedRetry==null) return jdbc.update("UPDATE t_command SET status=status WHERE cmd_id=? AND status=?",cmdId,expectedStatus);
        return jdbc.update("UPDATE t_command SET status=status WHERE cmd_id=? AND status=? AND retry_count=?",cmdId,expectedStatus,expectedRetry);
    }

    public int markTimeout(String cmdId) {
        return jdbc.update("""
                UPDATE t_command SET payload = %s, status = ?, finished_at = CURRENT_TIMESTAMP, result = ?
                WHERE cmd_id = ? AND status = ?
                """.formatted(withoutRetryReference(database)), ST_TIMEOUT, JsonUtils.write(Map.of("reason", "ack-timeout")), cmdId, ST_SENT);
    }

    /** Agent ACK 推进状态机；终态附带结果 JSON */
    public int onAck(String agentId, RptAck ack) {
        short target = switch (ack.getStage()) {
            case RECEIVED -> ST_RECEIVED;
            case RUNNING -> ST_RUNNING;
            case DONE -> ST_DONE;
            case FAILED -> ST_FAILED;
            default -> -1;
        };
        if (target < 0) {
            return 0;
        }
        // Delivery owns this row from lockForDelivery through the SENT commit,
        // but its network write can expose the command before that commit.
        // Lock by identity including PENDING so a fast ACK waits for delivery;
        // the transitions below still reject a genuinely unsent command.
        boolean terminal = target == ST_DONE || target == ST_FAILED;
        if (jdbc.update("""
                UPDATE t_command SET status=status
                WHERE cmd_id=? AND agent_id=? AND status IN (0,1,2,3)
                """, ack.getCmdId(), agentId) != 1) {
            if (terminal && jdbc.update("""
                    UPDATE t_command SET status=status
                    WHERE cmd_id=? AND agent_id=? AND status=?
                    """, ack.getCmdId(), agentId, ST_TIMEOUT) == 1) {
                recordLateAckAfterTimeout(agentId, ack);
            }
            return 0;
        }
        String result = terminal
                ? JsonUtils.write(Map.of("code", ack.getCode(), "message", ack.getMessage()))
                : null;
        if (terminal) {
            return jdbc.update("""
                    UPDATE t_command
                    SET payload = %s, status = ?, acked_at = COALESCE(acked_at, CURRENT_TIMESTAMP), finished_at = CURRENT_TIMESTAMP,
                        result = ?
                    WHERE cmd_id = ? AND agent_id = ? AND status IN (1,2,3)
                    """.formatted(withoutRetryReference(database)), target, result, ack.getCmdId(), agentId);
        }
        return jdbc.update("""
                UPDATE t_command
                SET payload = %s, status = ?, acked_at = COALESCE(acked_at, CURRENT_TIMESTAMP)
                WHERE cmd_id = ? AND agent_id = ? AND status>=1 AND status<?
                """.formatted(withoutRetryReference(database)), target, ack.getCmdId(), agentId,target);
    }

    private void recordLateAckAfterTimeout(String agentId, RptAck ack) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT result FROM t_command WHERE cmd_id = ? AND agent_id = ? AND status = ?",
                ack.getCmdId(), agentId, ST_TIMEOUT);
        if (rows.isEmpty()) {
            return;
        }
        Map<String, Object> merged = new LinkedHashMap<>();
        Object raw = rows.getFirst().get("result");
        if (raw != null) {
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> parsed = JsonUtils.read(String.valueOf(raw), Map.class);
                if (parsed != null) {
                    merged.putAll(parsed);
                }
            } catch (RuntimeException ignored) {
                merged.put("reason", "ack-timeout");
            }
        }
        if (merged.containsKey("late_ack")) {
            return;
        }
        merged.putIfAbsent("reason", "ack-timeout");
        merged.put("timed_out", true);
        Map<String, Object> lateAck = new LinkedHashMap<>();
        lateAck.put("stage", ack.getStage().name());
        lateAck.put("code", ack.getCode());
        lateAck.put("message", ack.getMessage());
        lateAck.put("received_at", Instant.now().toString());
        merged.put("late_ack", lateAck);
        jdbc.update("""
                UPDATE t_command
                SET acked_at = COALESCE(acked_at, CURRENT_TIMESTAMP), result = ?
                WHERE cmd_id = ? AND agent_id = ? AND status = ?
                """, JsonUtils.write(merged), ack.getCmdId(), agentId, ST_TIMEOUT);
    }

    /** 待超时判定的 SENT 指令：下发超过 30s 仍未 RECEIVED */
    public List<Map<String, Object>> findAckTimedout() {
        return jdbc.queryForList("""
                SELECT id, cmd_id, agent_id, retry_count
                FROM t_command
                WHERE status = ? AND COALESCE(sent_at,created_at) < ?
                """, ST_SENT, database.timestampBefore(Duration.ofSeconds(ACK_TIMEOUT_SECONDS)));
    }

    public Optional<Map<String, Object>> findByCmdId(String cmdId) {
        return jdbc.queryForList("SELECT * FROM t_command WHERE cmd_id = ?", cmdId).stream().findFirst();
    }

    public int markDone(String cmdId, String summary) {
        return jdbc.update("""
                UPDATE t_command SET payload = %s, status = ?, acked_at = COALESCE(acked_at, CURRENT_TIMESTAMP),
                  finished_at = CURRENT_TIMESTAMP, result = ?
                WHERE cmd_id = ? AND status NOT IN (?, ?, ?)
                """.formatted(withoutRetryReference(database)), ST_DONE, JsonUtils.write(Map.of("code", 0, "message", summary == null ? "" : summary)), cmdId,
                ST_DONE, ST_FAILED, ST_TIMEOUT);
    }

    public int markFailed(String cmdId, String reason) {
        return jdbc.update("""
                UPDATE t_command SET payload = %s, status = ?, finished_at = CURRENT_TIMESTAMP, result = ?
                WHERE cmd_id = ? AND status NOT IN (?, ?, ?)
                """.formatted(withoutRetryReference(database)), ST_FAILED, JsonUtils.write(Map.of("reason", reason)), cmdId,
                ST_DONE, ST_FAILED, ST_TIMEOUT);
    }

    public List<Map<String, Object>> findPendingByAgent(String agentId) {
        return findPendingByAgent(agentId, 1000, System.currentTimeMillis());
    }

    public List<Map<String, Object>> findPendingByAgent(String agentId, int limit) {
        return findPendingByAgent(agentId, limit, System.currentTimeMillis());
    }

    public List<Map<String, Object>> findPendingByAgent(String agentId, int limit, long nowMs) {
        if (limit < 1 || limit > 1000) throw new IllegalArgumentException("invalid_command_poll_limit");
        return jdbc.queryForList("""
                SELECT * FROM t_command
                WHERE agent_id = ? AND status = ? AND not_before_ms <= ?
                ORDER BY priority ASC, not_before_ms ASC, created_at ASC, id ASC
                LIMIT ?
                """, agentId, ST_PENDING, nowMs, limit);
    }

    /** One indexed lookup for a bounded batch of locally owned streams. */
    public List<String> findPendingAgents(List<String> agents) {
        return findDuePendingAgents(agents, System.currentTimeMillis());
    }

    public List<String> findDuePendingAgents(List<String> agents, long nowMs) {
        if (agents.size() > 256) throw new IllegalArgumentException("invalid_command_agent_batch");
        if (agents.isEmpty()) return List.of();
        var args = new java.util.ArrayList<Object>(agents);
        args.add(ST_PENDING);
        args.add(nowMs);
        return jdbc.queryForList("SELECT DISTINCT agent_id FROM t_command WHERE agent_id IN ("
                + String.join(",", java.util.Collections.nCopies(agents.size(), "?"))
                + ") AND status = ? AND not_before_ms <= ? ORDER BY agent_id", String.class, args.toArray());
    }

    public List<String> findDueCriticalPendingAgents(List<String> agents, long nowMs) {
        if (agents.size() > 256) throw new IllegalArgumentException("invalid_command_agent_batch");
        if (agents.isEmpty()) return List.of();
        var args = new java.util.ArrayList<Object>(agents);
        args.add(ST_PENDING);
        args.add(PRIORITY_CRITICAL);
        args.add(nowMs);
        return jdbc.queryForList("SELECT DISTINCT agent_id FROM t_command WHERE agent_id IN ("
                + String.join(",", java.util.Collections.nCopies(agents.size(), "?"))
                + ") AND status = ? AND priority <= ? AND not_before_ms <= ? ORDER BY agent_id", String.class, args.toArray());
    }

    public Map<String, Object> dispatchQueueSummary(long nowMs) {
        return jdbc.queryForMap("""
                SELECT
                  COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms <= ? THEN 1 ELSE 0 END), 0) AS pending_ready,
                  COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms > ? THEN 1 ELSE 0 END), 0) AS pending_scheduled,
                  COALESCE(SUM(CASE WHEN status = 0 AND priority <= ? AND not_before_ms <= ? THEN 1 ELSE 0 END), 0) AS pending_critical,
                  COUNT(DISTINCT CASE WHEN status IN (0, 1, 2, 3) AND batch_id IS NOT NULL AND batch_id <> '' THEN batch_id END) AS active_batches,
                  COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0) AS sent_in_flight
                FROM t_command
                WHERE status IN (0, 1, 2, 3)
                """, nowMs, nowMs, PRIORITY_CRITICAL, nowMs);
    }

    public List<Map<String, Object>> recentBatches(int limit, long nowMs) {
        int safeLimit = Math.max(1, Math.min(limit, 100));
        return jdbc.queryForList("""
                SELECT
                  batch_id,
                  MIN(type) AS type,
                  MIN(priority) AS priority,
                  COUNT(*) AS total,
                  COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms > ? THEN 1 ELSE 0 END), 0) AS pending_scheduled,
                  COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms <= ? THEN 1 ELSE 0 END), 0) AS pending_ready,
                  COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0) AS sent,
                  COALESCE(SUM(CASE WHEN status IN (2, 3) THEN 1 ELSE 0 END), 0) AS running,
                  COALESCE(SUM(CASE WHEN status = 4 THEN 1 ELSE 0 END), 0) AS done,
                  COALESCE(SUM(CASE WHEN status = 5 THEN 1 ELSE 0 END), 0) AS failed,
                  COALESCE(SUM(CASE WHEN status = 6 THEN 1 ELSE 0 END), 0) AS timeout,
                  MAX(batch_index) AS max_batch_index,
                  MIN(created_at) AS created_at
                FROM t_command
                WHERE batch_id IS NOT NULL AND batch_id <> ''
                GROUP BY batch_id
                ORDER BY MIN(created_at) DESC, MAX(id) DESC
                LIMIT ?
                """, nowMs, nowMs, safeLimit);
    }

    /** Counts pending rows created before complete protobuf command persistence existed. */
    public int countLegacyPending() {
        String commandPayload = database.jsonTextValue("payload", "command_b64");
        Integer count = jdbc.queryForObject("""
                SELECT count(*) FROM t_command
                WHERE status = ? AND COALESCE(%s, '') = ''
                """.formatted(commandPayload), Integer.class, ST_PENDING);
        return count == null ? 0 : count;
    }

    /** Explicitly resolves unrecoverable legacy commands instead of failing on each Agent reconnect. */
    public int failLegacyPending() {
        String commandPayload = database.jsonTextValue("payload", "command_b64");
        return jdbc.update("""
                UPDATE t_command
                SET status = ?, finished_at = CURRENT_TIMESTAMP, result = ?
                WHERE status = ? AND COALESCE(%s, '') = ''
                """.formatted(commandPayload), ST_FAILED,
                JsonUtils.write(Map.of("reason", "legacy command payload cannot be replayed")),
                ST_PENDING);
    }

    public List<Map<String, Object>> recentByAgent(String agentId, int limit) {
        return jdbc.queryForList("""
                SELECT * FROM t_command WHERE agent_id = ? ORDER BY created_at DESC LIMIT ?
                """, agentId, limit);
    }
}
