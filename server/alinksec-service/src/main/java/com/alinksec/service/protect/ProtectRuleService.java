package com.alinksec.service.protect;

import com.alinksec.proto.CmdProtectAction;
import com.alinksec.proto.Command;
import com.alinksec.service.command.CommandService;
import com.alinksec.common.util.JsonUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ColumnMapRowMapper;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

/**
 * 防护策略与安全处置（docs/05 §2）：
 * - t_protect_rule 规则源管理（诱饵/加密行为等内置规则的平台侧编辑）
 * - CmdProtectAction 下发：kill / isolate / restore
 */
@Service
public class ProtectRuleService {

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
        updateRule(ruleId, body, null);
    }

    /** 编辑规则并把变更后的策略同步绑定到操作人 {@code issuedBy}。 */
    public synchronized void updateRule(String ruleId, Map<String, Object> body, Long issuedBy) {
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
        // 规则变更 → 重建策略快照（版本递增 + 在线 Agent 即时热下发，离线 Agent 上线心跳补同步）
        policyStore.rebuild(issuedBy);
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

    /** 下发安全处置指令 */
    public String dispatchAction(String agentId, String action, String target, String reason, Long issuedBy) {
        CmdProtectAction.Action act = switch (action) {
            case "kill" -> CmdProtectAction.Action.KILL_PROCESS;
            case "isolate" -> CmdProtectAction.Action.ISOLATE_HOST;
            case "restore" -> CmdProtectAction.Action.RESTORE_ISOLATION;
            default -> throw new IllegalArgumentException("不支持的动作: " + action);
        };
        String normalizedTarget = act == CmdProtectAction.Action.KILL_PROCESS
                ? validateKillTarget(target)
                : (target == null ? "" : target);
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
