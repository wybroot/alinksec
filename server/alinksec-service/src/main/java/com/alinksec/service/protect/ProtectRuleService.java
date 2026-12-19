package com.alinksec.service.protect;

import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.common.util.JsonUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ColumnMapRowMapper;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 防护策略与安全处置（docs/05 §2）：
 * - t_protect_rule 规则源管理（诱饵/加密行为等内置规则的平台侧编辑）
 * - CmdProtectAction 下发：kill / isolate / restore
 */
@Service
public class ProtectRuleService {

    public static final int PROCESS_ACTION_CONTRACT = 1;
    public static final int DEFAULT_KILL_DEADLINE_SECONDS = 300;
    public static final int MIN_KILL_DEADLINE_SECONDS = 10;
    public static final int MAX_KILL_DEADLINE_SECONDS = 900;
    public static final long DEFAULT_IP_BLOCK_DURATION_SECONDS = 1800L;
    public static final long MIN_IP_BLOCK_DURATION_SECONDS = 60L;
    public static final long MAX_IP_BLOCK_DURATION_SECONDS = 86400L;

    private static final Logger log = LoggerFactory.getLogger(ProtectRuleService.class);

    private final JdbcTemplate jdbc;
    private final CommandService commandService;
    private final PolicyStoreService policyStore;

    public ProtectRuleService(JdbcTemplate jdbc, CommandService commandService, PolicyStoreService policyStore) {
        this.jdbc = jdbc;
        this.commandService = commandService;
        this.policyStore = policyStore;
    }

    /** 规则清单（按类型分组展示：诱饵/加密行为在前） */
    public List<Map<String, Object>> listRules() {
        return jdbc.query("""
                SELECT id, rule_id, name, type, CAST(match AS TEXT) AS match, CAST(actions AS TEXT) AS actions,
                       severity, enabled, built_in, version, updated_at
                FROM t_protect_rule
                ORDER BY (type = 'decoy') DESC, (type = 'ransom_behavior') DESC, rule_id
                """, (rs, index) -> {
            Map<String, Object> row = new ColumnMapRowMapper().mapRow(rs, index);
            row.put("match", JsonUtils.read(rs.getString("match"), Object.class));
            row.put("actions", JsonUtils.read(rs.getString("actions"), Object.class));
            row.put("enabled", rs.getBoolean("enabled"));
            row.put("built_in", rs.getBoolean("built_in"));
            return row;
        });
    }

    /** 编辑规则（match/actions/enabled；内置规则不可删只可调），version 递增 */
    public synchronized void updateRule(String ruleId, Map<String, Object> body) {
        updateRuleWithTrace(ruleId, body, null);
    }

    /** 编辑规则并把变更后的策略同步绑定到操作人 {@code issuedBy}。 */
    public synchronized void updateRule(String ruleId, Map<String, Object> body, Long issuedBy) {
        updateRuleWithTrace(ruleId, body, issuedBy);
    }

    /** 编辑规则并重建策略快照，返回策略版本与同步批次/指令 ID（BKL-035）。 */
    public synchronized PolicyStoreService.RebuildResult updateRuleWithTrace(String ruleId, Map<String, Object> body, Long issuedBy) {
        var existing = jdbc.queryForList("SELECT type, CAST(match AS TEXT) AS match, CAST(actions AS TEXT) AS actions FROM t_protect_rule WHERE rule_id = ?", ruleId);
        if (existing.isEmpty()) throw new IllegalArgumentException("规则不存在: " + ruleId);
        var rule = existing.getFirst();
        ProtectionPolicyValidator.validate((String) rule.get("type"),
                body.containsKey("match") ? body.get("match") : JsonUtils.read((String) rule.get("match"), Object.class),
                body.containsKey("actions") ? body.get("actions") : JsonUtils.read((String) rule.get("actions"), Object.class));
        if(ruleId.equals("PR-0004")) {
            var match=JsonUtils.read(JsonUtils.write(body.containsKey("match")?body.get("match"):JsonUtils.read((String)rule.get("match"),Object.class)));
            if(match.path("windows_contract").asInt()!=1) throw new IllegalArgumentException("Windows 登录规则不可降级契约");
        }
        if (body.containsKey("enabled") && !(body.get("enabled") instanceof Boolean)) throw new IllegalArgumentException("enabled 必须为布尔值");
        StringBuilder sql = new StringBuilder("UPDATE t_protect_rule SET updated_at = CURRENT_TIMESTAMP, version = version + 1");
        Object[] args = new Object[4];
        int n = 0;
        if (body.containsKey("match")) {
            sql.append(", match = ?");
            args[n++] = com.alinksec.common.util.JsonUtils.write(body.get("match"));
        }
        if (body.containsKey("actions")) {
            sql.append(", actions = ?");
            args[n++] = com.alinksec.common.util.JsonUtils.write(body.get("actions"));
        }
        if (body.containsKey("enabled")) {
            sql.append(", enabled = ?");
            args[n++] = Boolean.TRUE.equals(body.get("enabled"));
        }
        sql.append(" WHERE rule_id = ?");
        args[n++] = ruleId;
        int rows = jdbc.update(sql.toString(), java.util.Arrays.copyOf(args, n));
        if (rows == 0) {
            throw new IllegalArgumentException("规则不存在: " + ruleId);
        }
        // 规则变更 → 重建策略快照（版本递增 + 在线 Agent 同批次即时热下发，离线 Agent 上线心跳补同步）
        PolicyStoreService.RebuildResult result = policyStore.rebuildWithTrace(issuedBy);
        if (result == null) {
            String fallbackVersion = policyStore.rebuild(issuedBy);
            return new PolicyStoreService.RebuildResult(fallbackVersion == null ? "" : fallbackVersion, null, List.of(), 0);
        }
        return result;
    }

    /** 双向追溯规则变更审计与策略同步批次/单条同步指令（BKL-035）。 */
    public Map<String, Object> tracePolicySync(String batchId, String cmdId) {
        String resolvedBatchId = batchId == null ? "" : batchId.trim();
        String requestedCmdId = cmdId == null ? "" : cmdId.trim();
        if (resolvedBatchId.isEmpty() && requestedCmdId.isEmpty()) {
            throw new IllegalArgumentException("batchId 或 cmdId 至少提供一个");
        }
        if (resolvedBatchId.isEmpty()) {
            var found = jdbc.queryForList("""
                    SELECT batch_id FROM t_command WHERE cmd_id = ? AND type = 'policy_sync'
                    """, requestedCmdId);
            if (found.isEmpty()) {
                throw new IllegalArgumentException("策略同步指令不存在: " + requestedCmdId);
            }
            Object rawBatch = found.get(0).get("batch_id");
            resolvedBatchId = rawBatch == null ? "" : String.valueOf(rawBatch).trim();
        }
        List<Map<String, Object>> cmds;
        if (!resolvedBatchId.isEmpty()) {
            cmds = jdbc.queryForList("""
                    SELECT c.cmd_id, c.batch_id, c.agent_id, a.hostname, c.status, c.retry_count,
                           c.issued_by, u.username AS operator, c.created_at, c.sent_at, c.finished_at,
                           CAST(c.payload AS TEXT) AS payload_json, CAST(c.result AS TEXT) AS result_json
                    FROM t_command c
                    LEFT JOIN t_agent a ON a.agent_id = c.agent_id
                    LEFT JOIN t_user u ON u.id = c.issued_by
                    WHERE c.type = 'policy_sync' AND c.batch_id = ?
                    ORDER BY c.batch_index ASC, c.id ASC
                    """, resolvedBatchId);
        } else {
            cmds = jdbc.queryForList("""
                    SELECT c.cmd_id, c.batch_id, c.agent_id, a.hostname, c.status, c.retry_count,
                           c.issued_by, u.username AS operator, c.created_at, c.sent_at, c.finished_at,
                           CAST(c.payload AS TEXT) AS payload_json, CAST(c.result AS TEXT) AS result_json
                    FROM t_command c
                    LEFT JOIN t_agent a ON a.agent_id = c.agent_id
                    LEFT JOIN t_user u ON u.id = c.issued_by
                    WHERE c.type = 'policy_sync' AND c.cmd_id = ?
                    """, requestedCmdId);
        }
        String policyVersion = "";
        for (Map<String, Object> row : cmds) {
            var payload = parseJsonObject(row.remove("payload_json"));
            var result = parseJsonObject(row.remove("result_json"));
            String ver = extractPolicyVersion(payload);
            row.put("policy_version", ver);
            if (policyVersion.isEmpty() && !ver.isEmpty()) {
                policyVersion = ver;
            }
            row.put("result_message", result.path("message").asText(result.path("reason").asText("")));
        }
        Map<String, Object> audit = null;
        if (!resolvedBatchId.isEmpty()) {
            var audits = jdbc.queryForList("""
                    SELECT id, uid, username, action, target_type, target_id, command_id,
                           business_ok, error_code, detail_summary, created_at
                    FROM t_audit_log
                    WHERE action = 'protect_rule_update' AND command_id = ?
                    ORDER BY id DESC LIMIT 1
                    """, resolvedBatchId);
            if (!audits.isEmpty()) {
                audit = audits.get(0);
                if (policyVersion.isEmpty() && audit.get("detail_summary") != null) {
                    String summary = String.valueOf(audit.get("detail_summary"));
                    for (String part : summary.split(",")) {
                        if (part.trim().startsWith("policy_version=")) {
                            policyVersion = part.trim().substring("policy_version=".length());
                            break;
                        }
                    }
                }
            }
        }
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("batchId", resolvedBatchId);
        out.put("policyVersion", policyVersion);
        out.put("audit", audit);
        out.put("commands", cmds);
        return out;
    }

    private static String extractPolicyVersion(com.fasterxml.jackson.databind.JsonNode payload) {
        String encoded = payload.path("command_b64").asText("");
        if (!encoded.isBlank()) {
            try {
                Command cmd = Command.parseFrom(java.util.Base64.getDecoder().decode(encoded));
                if (cmd.hasPolicySync()) {
                    return cmd.getPolicySync().getPolicyVersion();
                }
            } catch (Exception ignored) {
                // fallback below
            }
        }
        var ps = payload.has("policySync") ? payload.path("policySync") : payload.path("policy_sync");
        return ps.has("policyVersion") ? ps.path("policyVersion").asText("") : ps.path("policy_version").asText("");
    }

    /** 拦截记录：诱饵/加密行为与 EDR 进程事件（t_alert，含处置动作） */
    public List<Map<String, Object>> listBlocks(int limit) {
        return jdbc.queryForList("""
                SELECT t.id, t.alert_no, t.agent_id, a.hostname, t.rule_id, t.event_type, t.severity, t.severity_source, t.severity_level,
                       t.title, t.detail, t.action_taken, t.first_time, t.last_time, t.count
                FROM v_alert_severity t LEFT JOIN t_agent a ON a.agent_id = t.agent_id
                WHERE t.event_type IN ('decoy_tamper', 'ransom_behavior', 'process', 'file_tamper', 'login_crack', 'login_anomaly')
                ORDER BY t.last_time DESC LIMIT ?
                """, limit);
    }

    /** 手动/自动安全处置命令追踪（t_command.type='protect_action'，含操作人、目标进程实例与回执/迟到 ACK） */
    public List<Map<String, Object>> listActions(String agentId, int limit) {
        int safeLimit = Math.max(1, Math.min(limit, 100));
        StringBuilder sql = new StringBuilder("""
                SELECT c.cmd_id, c.agent_id, a.hostname, c.status, c.retry_count,
                       c.created_at, c.sent_at, c.finished_at, c.issued_by, u.username AS operator,
                       CAST(c.payload AS TEXT) AS payload_json, CAST(c.result AS TEXT) AS result_json
                FROM t_command c
                LEFT JOIN t_agent a ON a.agent_id = c.agent_id
                LEFT JOIN t_user u ON u.id = c.issued_by
                WHERE c.type = 'protect_action'
                """);
        java.util.List<Object> args = new java.util.ArrayList<>();
        if (agentId != null && !agentId.isBlank()) {
            sql.append(" AND c.agent_id = ?");
            args.add(agentId.trim());
        }
        sql.append(" ORDER BY c.id DESC LIMIT ?");
        args.add(safeLimit);
        List<Map<String, Object>> rows = jdbc.queryForList(sql.toString(), args.toArray());
        for (Map<String, Object> row : rows) {
            var payload = parseJsonObject(row.remove("payload_json"));
            var result = parseJsonObject(row.remove("result_json"));
            String actionName = "";
            String targetVal = "";
            String reasonVal = "";
            long ct = 0L;
            String exeVal = "";
            long durationSec = 0L;
            String encoded = payload.path("command_b64").asText("");
            if (!encoded.isBlank()) {
                try {
                    Command cmd = Command.parseFrom(java.util.Base64.getDecoder().decode(encoded));
                    if (cmd.hasProtectAction()) {
                        CmdProtectAction pa = cmd.getProtectAction();
                        actionName = pa.getAction().name();
                        targetVal = pa.getTarget();
                        reasonVal = pa.getReason();
                        ct = pa.getProcessCreateTimeMs();
                        exeVal = pa.getProcessExe();
                        durationSec = pa.getDurationSec();
                    }
                } catch (Exception ignored) {
                    // Fallback to JSON fields below.
                }
            }
            if (actionName.isEmpty()) {
                var pa = payload.path("protectAction");
                if (pa.isMissingNode()) {
                    pa = payload.path("protect_action");
                }
                actionName = pa.path("action").asText("");
                targetVal = pa.path("target").asText("");
                reasonVal = pa.path("reason").asText("");
                ct = pa.has("processCreateTimeMs") ? pa.path("processCreateTimeMs").asLong(0L)
                        : pa.path("process_create_time_ms").asLong(0L);
                exeVal = pa.has("processExe") ? pa.path("processExe").asText("") : pa.path("process_exe").asText("");
                durationSec = pa.has("durationSec") ? pa.path("durationSec").asLong(0L) : pa.path("duration_sec").asLong(0L);
            }
            row.put("action", actionName);
            row.put("target", targetVal);
            row.put("reason", reasonVal);
            row.put("process_create_time_ms", ct);
            row.put("process_exe", exeVal);
            row.put("duration_sec", durationSec);
            row.put("result_message", result.path("message").asText(result.path("reason").asText("")));
            row.put("result_code", result.has("code") ? result.path("code").asInt(0) : null);
            if (result.has("late_ack") && result.get("late_ack").isObject()) {
                row.put("late_ack", JsonUtils.read(result.get("late_ack").toString(), Map.class));
            }
        }
        return rows;
    }

    private static com.fasterxml.jackson.databind.JsonNode parseJsonObject(Object raw) {
        if (raw == null) {
            return JsonUtils.mapper().createObjectNode();
        }
        try {
            var node = JsonUtils.read(String.valueOf(raw));
            return node != null && node.isObject() ? node : JsonUtils.mapper().createObjectNode();
        } catch (RuntimeException ignored) {
            return JsonUtils.mapper().createObjectNode();
        }
    }

    /** 下发安全处置指令 */
    public String dispatchAction(String agentId, String action, String target, String reason, Long issuedBy) {
        return dispatchAction(agentId, action, target, reason, issuedBy, null, null, null, null);
    }

    /** 下发绑定进程实例标识与有效期限的安全处置指令 */
    public String dispatchAction(String agentId, String action, String target, String reason, Long issuedBy,
                                 Long processCreateTimeMs, String processExe, Integer deadlineSec) {
        return dispatchAction(agentId, action, target, reason, issuedBy, processCreateTimeMs, processExe, deadlineSec, null);
    }

    /** 下发安全处置指令：kill / isolate / restore / block_ip / unblock_ip */
    public String dispatchAction(String agentId, String action, String target, String reason, Long issuedBy,
                                 Long processCreateTimeMs, String processExe, Integer deadlineSec, Long durationSec) {
        CmdProtectAction.Action act = switch (action) {
            case "kill" -> CmdProtectAction.Action.KILL_PROCESS;
            case "isolate" -> CmdProtectAction.Action.ISOLATE_HOST;
            case "restore" -> CmdProtectAction.Action.RESTORE_ISOLATION;
            case "block_ip" -> CmdProtectAction.Action.BLOCK_IP;
            case "unblock_ip" -> CmdProtectAction.Action.UNBLOCK_IP;
            default -> throw new IllegalArgumentException("不支持的动作: " + action);
        };
        if (act == CmdProtectAction.Action.BLOCK_IP || act == CmdProtectAction.Action.UNBLOCK_IP) {
            String ip = validateManualBlockIp(target);
            requireActiveHost(agentId);
            int ttlSec = deadlineSec == null ? DEFAULT_KILL_DEADLINE_SECONDS : deadlineSec;
            if (ttlSec < MIN_KILL_DEADLINE_SECONDS || ttlSec > MAX_KILL_DEADLINE_SECONDS) {
                throw new IllegalArgumentException("IP 处置派发期限必须在 " + MIN_KILL_DEADLINE_SECONDS
                        + " 至 " + MAX_KILL_DEADLINE_SECONDS + " 秒之间");
            }
            long blockDuration = 0L;
            if (act == CmdProtectAction.Action.BLOCK_IP) {
                blockDuration = durationSec == null ? DEFAULT_IP_BLOCK_DURATION_SECONDS : durationSec;
                if (blockDuration < MIN_IP_BLOCK_DURATION_SECONDS || blockDuration > MAX_IP_BLOCK_DURATION_SECONDS) {
                    throw new IllegalArgumentException("手动封禁时长必须在 " + MIN_IP_BLOCK_DURATION_SECONDS
                            + " 至 " + MAX_IP_BLOCK_DURATION_SECONDS + " 秒之间");
                }
            }
            long deadlineMs = Instant.now().plusSeconds(ttlSec).toEpochMilli();
            String cmdId = commandService.dispatch(agentId, Command.newBuilder()
                    .setProtectAction(CmdProtectAction.newBuilder()
                            .setAction(act)
                            .setTarget(ip)
                            .setDurationSec(blockDuration)
                            .setReason(reason == null ? "" : reason)
                            .setDispatchDeadlineUnixMs(deadlineMs)),
                    issuedBy);
            log.info("人工 IP 处置已下发: agent={} action={} target={} durationSec={} deadlineMs={}",
                    agentId, action, ip, blockDuration, deadlineMs);
            return cmdId;
        }
        if (act != CmdProtectAction.Action.KILL_PROCESS) {
            String normalizedTarget = target == null ? "" : target;
            String cmdId = commandService.dispatch(agentId, Command.newBuilder()
                    .setProtectAction(CmdProtectAction.newBuilder()
                            .setAction(act)
                            .setIsolationContract(act == CmdProtectAction.Action.ISOLATE_HOST ? 1 : 0)
                            .setTarget(normalizedTarget)
                            .setReason(reason == null ? "" : reason)),
                    issuedBy);
            log.info("安全处置已下发: agent={} action={} target={}", agentId, action, normalizedTarget);
            return cmdId;
        }

        String normalizedTarget = validateKillTarget(target);
        int ttlSec = deadlineSec == null ? DEFAULT_KILL_DEADLINE_SECONDS : deadlineSec;
        if (ttlSec < MIN_KILL_DEADLINE_SECONDS || ttlSec > MAX_KILL_DEADLINE_SECONDS) {
            throw new IllegalArgumentException("kill 有效期限必须在 " + MIN_KILL_DEADLINE_SECONDS
                    + " 至 " + MAX_KILL_DEADLINE_SECONDS + " 秒之间");
        }
        String boundExe = validateProcessExe(processExe);
        requireProcessActionContract(agentId);

        long boundCreateTimeMs = 0L;
        if (normalizedTarget.matches("[1-9][0-9]*")) {
            int pid = Integer.parseInt(normalizedTarget);
            var observed = jdbc.queryForList("""
                    SELECT create_time_ms, exe FROM t_asset_process
                    WHERE agent_id = ? AND pid = ? ORDER BY updated_at DESC LIMIT 1
                    """, agentId, pid);
            long snapshotCreateTime = observed.isEmpty() || !(observed.get(0).get("create_time_ms") instanceof Number n)
                    ? 0L : n.longValue();
            String snapshotExe = observed.isEmpty() || observed.get(0).get("exe") == null
                    ? "" : String.valueOf(observed.get(0).get("exe")).trim();

            if (processCreateTimeMs != null) {
                if (processCreateTimeMs <= 0) {
                    throw new IllegalArgumentException("processCreateTimeMs 必须为正整数时间戳");
                }
                if (snapshotCreateTime > 0 && snapshotCreateTime != processCreateTimeMs) {
                    throw new IllegalArgumentException("目标 PID 对应的进程实例已变化，请刷新主机进程列表后重新确认");
                }
                if (!boundExe.isEmpty() && !snapshotExe.isEmpty() && !Objects.equals(boundExe, snapshotExe)) {
                    throw new IllegalArgumentException("目标 PID 对应的可执行路径已变化，请刷新主机进程列表后重新确认");
                }
                boundCreateTimeMs = processCreateTimeMs;
                if (boundExe.isEmpty() && !snapshotExe.isEmpty()) {
                    boundExe = snapshotExe;
                }
            } else if (snapshotCreateTime > 0) {
                boundCreateTimeMs = snapshotCreateTime;
                if (boundExe.isEmpty() && !snapshotExe.isEmpty()) {
                    boundExe = snapshotExe;
                }
            } else {
                throw new IllegalArgumentException("按 PID 终止进程必须绑定明确的进程启动时间（processCreateTimeMs），请刷新主机进程列表后重试");
            }
        } else {
            boundExe = normalizedTarget;
        }

        long deadlineMs = Instant.now().plusSeconds(ttlSec).toEpochMilli();
        CmdProtectAction.Builder pa = CmdProtectAction.newBuilder()
                .setAction(act)
                .setTarget(normalizedTarget)
                .setReason(reason == null ? "" : reason)
                .setProcessActionContract(PROCESS_ACTION_CONTRACT)
                .setDispatchDeadlineUnixMs(deadlineMs);
        if (boundCreateTimeMs > 0) {
            pa.setProcessCreateTimeMs(boundCreateTimeMs);
        }
        if (!boundExe.isEmpty()) {
            pa.setProcessExe(boundExe);
        }
        String cmdId = commandService.dispatch(agentId, Command.newBuilder().setProtectAction(pa), issuedBy);
        log.info("安全处置已下发: agent={} action={} target={} createTimeMs={} deadlineMs={}",
                agentId, action, normalizedTarget, boundCreateTimeMs, deadlineMs);
        return cmdId;
    }

    private void requireActiveHost(String agentId) {
        var rows = jdbc.queryForList("""
                SELECT status, deleted FROM t_agent WHERE agent_id = ?
                """, agentId);
        if (rows.size() != 1) {
            throw new IllegalArgumentException("目标主机不存在: " + agentId);
        }
        var host = rows.get(0);
        int status = host.get("status") instanceof Number n ? n.intValue() : -1;
        boolean deleted = DatabaseDialect.readBoolean(host.get("deleted"));
        if (deleted || status == 4) {
            throw new IllegalArgumentException("目标主机已禁用或已删除，拒绝下发安全处置");
        }
    }

    public static String validateManualBlockIp(String rawTarget) {
        if (rawTarget == null || rawTarget.isBlank()) {
            throw new IllegalArgumentException("目标 IP 必填");
        }
        String ip = rawTarget.trim();
        if (ip.length() > 64 || ip.contains("/") || ip.contains("%") || ip.contains(" ")) {
            throw new IllegalArgumentException("目标必须是单个合法 IPv4 或 IPv6 地址（不支持网段或域名）");
        }
        boolean literalV4 = ip.matches("^(?:\\d{1,3}\\.){3}\\d{1,3}$");
        boolean literalV6 = ip.contains(":") && ip.matches("^[0-9a-fA-F:.]+$");
        if (!literalV4 && !literalV6) {
            throw new IllegalArgumentException("目标必须是单个合法 IPv4 或 IPv6 地址（不支持网段或域名）");
        }
        java.net.InetAddress addr;
        try {
            addr = java.net.InetAddress.getByName(ip);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalArgumentException("目标 IP 格式无效: " + ip);
        }
        if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
            throw new IllegalArgumentException("拒绝封禁回环、未指定、链路本地或组播地址: " + ip);
        }
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4 && (bytes[0] & 0xff) == 255 && (bytes[1] & 0xff) == 255
                && (bytes[2] & 0xff) == 255 && (bytes[3] & 0xff) == 255) {
            throw new IllegalArgumentException("拒绝封禁广播地址: " + ip);
        }
        return addr.getHostAddress();
    }

    private void requireProcessActionContract(String agentId) {
        var rows = jdbc.queryForList("""
                SELECT status, deleted, process_action_contract FROM t_agent WHERE agent_id = ?
                """, agentId);
        if (rows.size() != 1) {
            throw new IllegalArgumentException("目标主机不存在: " + agentId);
        }
        var host = rows.get(0);
        int status = host.get("status") instanceof Number n ? n.intValue() : -1;
        boolean deleted = DatabaseDialect.readBoolean(host.get("deleted"));
        int contract = host.get("process_action_contract") instanceof Number n ? n.intValue() : 0;
        if (deleted || status == 4) {
            throw new IllegalArgumentException("目标主机已禁用或已删除，拒绝下发高风险处置");
        }
        if (contract != PROCESS_ACTION_CONTRACT) {
            throw new IllegalArgumentException("目标主机 Agent 未上报进程实例核验契约 1，拒绝执行高风险进程终止；请先升级并连接支持实例绑定的 Agent");
        }
    }

    private static String validateProcessExe(String processExe) {
        if (processExe == null) {
            return "";
        }
        for (int i = 0; i < processExe.length(); i++) {
            char ch = processExe.charAt(i);
            if (ch < 0x20 || ch == 0x7f) {
                throw new IllegalArgumentException("processExe 包含非法控制字符");
            }
        }
        return processExe.trim();
    }

    /**
     * 校验手动查杀目标：仅允许规范正 32 位十进制 PID 或明确绝对路径，拒绝 0、负数、溢出及数字样式模糊输入。
     */
    public static String validateKillTarget(String target) {
        if (target == null) {
            throw new IllegalArgumentException("kill 目标不能为空");
        }
        for (int i = 0; i < target.length(); i++) {
            char ch = target.charAt(i);
            if (ch < 0x20 || ch == 0x7f) {
                throw new IllegalArgumentException("kill 目标包含非法控制字符");
            }
        }
        String trimmed = target.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("kill 目标不能为空");
        }
        if (isAbsoluteExecutablePath(trimmed)) {
            return trimmed;
        }
        if (!trimmed.matches("[1-9][0-9]*")) {
            throw new IllegalArgumentException("kill 目标必须为正整数 PID 或绝对可执行路径: " + trimmed);
        }
        try {
            long parsed = Long.parseLong(trimmed);
            if (parsed <= 0 || parsed > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("kill 目标 PID 超出有效正整数范围: " + trimmed);
            }
            return Long.toString(parsed);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("kill 目标 PID 超出有效正整数范围: " + trimmed, e);
        }
    }

    private static boolean isAbsoluteExecutablePath(String path) {
        if (path.startsWith("/")) {
            for (int i = 1; i < path.length(); i++) {
                if (path.charAt(i) != '/') {
                    return true;
                }
            }
            return false;
        }
        if (path.startsWith("\\\\")) {
            for (int i = 2; i < path.length(); i++) {
                if (path.charAt(i) != '\\') {
                    return true;
                }
            }
            return false;
        }
        if (path.length() >= 3) {
            char drive = path.charAt(0);
            boolean asciiLetter = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
            char sep = path.charAt(2);
            if (asciiLetter && path.charAt(1) == ':' && (sep == '\\' || sep == '/')) {
                for (int i = 3; i < path.length(); i++) {
                    char ch = path.charAt(i);
                    if (ch != '\\' && ch != '/') {
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
