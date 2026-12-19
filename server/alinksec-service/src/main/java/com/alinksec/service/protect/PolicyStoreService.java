package com.alinksec.service.protect;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.DatabaseDialect;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

/**
 * 策略存储与热下发（docs/04 §策略同步）：
 * - t_policy_state 单行表：version 递增 + 全量策略快照 content；
 * - 快照由 t_protect_rule 聚合生成（PR-0010 诱饵 + PR-0011 加密行为 → policy_json.decoy 段）；
 * - 规则编辑 → rebuild：bump 版本并即时推送在线 Agent；离线 Agent 上线后心跳版本落后自动补同步。
 */
@Service
public class PolicyStoreService {
    @org.springframework.beans.factory.annotation.Autowired
    private com.alinksec.service.cluster.ClusterRuntime clusterRuntime;


    private static final Logger log = LoggerFactory.getLogger(PolicyStoreService.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @org.springframework.beans.factory.annotation.Autowired
    private org.springframework.transaction.PlatformTransactionManager transactionManager;
    private final JdbcTemplate jdbc;
    private final CommandService commandService;

    public PolicyStoreService(JdbcTemplate jdbc, CommandService commandService) {
        this.jdbc = jdbc;
        this.commandService = commandService;
    }

    /** 启动时确保策略行存在并完成首次聚合 */
    @PostConstruct
    public void init() {
        ensureProtectionRules();
        Integer rows = jdbc.queryForObject("SELECT count(*) FROM t_policy_state WHERE id = 1", Integer.class);
        if (rows == null || rows == 0) {
            jdbc.update("INSERT INTO t_policy_state (id, version, content) VALUES (1, 1, '{}') ON CONFLICT(id) DO NOTHING");
        }
        String stored = contentJson();
        if (stored == null || stored.isBlank()
                || !JsonUtils.read(stored).equals(JsonUtils.read(buildFromRules()))) {
            rebuild();
        }
    }

    private void ensureProtectionRules() {
        jdbc.update("""
                INSERT INTO t_protect_rule(rule_id, name, type, match, actions, severity, enabled, built_in)
                VALUES ('PR-0002', '关键文件完整性防护', 'file_integrity',
                  '{"platforms":["linux"],"paths":["/etc/passwd","/etc/group","/etc/shadow","/etc/sudoers","/etc/ssh/sshd_config"],"max_file_bytes":1048576}',
                  '["alert"]', 3, true, true)
                ON CONFLICT(rule_id) DO NOTHING
                """);
        jdbc.update("""
                INSERT INTO t_protect_rule(rule_id, name, type, match, actions, severity, enabled, built_in)
                VALUES ('PR-0003', 'SSH 登录防护', 'login',
                  '{"platforms":["linux"],"window_sec":300,"failure_threshold":5,"cooldown_sec":300,"block_duration_sec":600,"ssh_ports":[22],"trusted_ips":[],"user_exclude":[],"off_hours_enabled":false,"allowed_start_hour":8,"allowed_end_hour":20,"timezone":"Local"}',
                  '["alert"]', 3, true, true)
                ON CONFLICT(rule_id) DO NOTHING
                """);
        jdbc.update("""
                INSERT INTO t_protect_rule(rule_id, name, type, match, actions, severity, enabled, built_in)
                VALUES ('PR-0004', 'Windows 登录防护', 'login',
                  '{"platforms":["windows"],"windows_contract":1,"window_sec":300,"failure_threshold":5,"cooldown_sec":300,"block_duration_sec":600,"windows_ports":[3389],"windows_logon_types":[3,10],"trusted_ips":[],"user_exclude":[],"off_hours_enabled":false,"allowed_start_hour":8,"allowed_end_hour":20,"timezone":"Local"}',
                  '["alert"]', 3, false, true)
                ON CONFLICT(rule_id) DO NOTHING
                """);
    }

    /** 当前策略版本（"vN"；t_protect_rule 变更 → rebuild 递增） */
    public String currentVersion() {
        return "v" + jdbc.queryForObject("SELECT version FROM t_policy_state WHERE id = 1", Long.class);
    }

    /** 当前全量策略快照（policy_json；Agent 端解析 decoy 段热更新 guard） */
    public String contentJson() {
        return jdbc.queryForObject("SELECT CAST(content AS TEXT) FROM t_policy_state WHERE id = 1", String.class);
    }

    public record RebuildResult(String policyVersion, String batchId, List<String> commandIds, int dispatchedCount) {}

    /**
     * 重建快照并递增版本，随后即时推送在线 Agent（离线 Agent 由心跳版本比对补同步）。
     *
     * @return 新版本号
     */
    public synchronized String rebuild() {
        return rebuild(null);
    }

    /** 重建快照并递增版本，绑定下发操作人 {@code issuedBy}。 */
    public synchronized String rebuild(Long issuedBy) {
        return rebuildWithTrace(issuedBy).policyVersion();
    }

    /** 重建快照并递增版本，同时返回策略版本、同步批次编号与全部在线下发指令 ID（BKL-035）。 */
    public synchronized RebuildResult rebuildWithTrace(Long issuedBy) {
        if(transactionManager==null)return rebuildLocked(issuedBy);
        return new org.springframework.transaction.support.TransactionTemplate(transactionManager).execute(status->rebuildLocked(issuedBy));
    }
    private RebuildResult rebuildLocked(Long issuedBy) {
        jdbc.update("UPDATE t_policy_state SET version=version WHERE id=1");
        String content = buildFromRules();
        Long version = jdbc.queryForObject(
                "UPDATE t_policy_state SET version = version + 1, content = ?, updated_at = CURRENT_TIMESTAMP " +
                        "WHERE id = 1 RETURNING version", Long.class, content);
        String persisted = contentJson();
        log.info("策略快照已重建: version={} content_bytes={}", version, persisted != null ? persisted.length() : 0);
        return pushToOnlineAgents(issuedBy, "v" + version, persisted != null ? persisted : content);
    }

    /** 聚合 t_protect_rule → policy_json（诱饵配置 + EDR 进程规则）。 */
    private String buildFromRules() {
        ObjectNode root = MAPPER.createObjectNode();
        var virus=jdbc.queryForList("SELECT realtime_enabled,realtime_action FROM t_virus_state WHERE id=1");
        if(!virus.isEmpty()) root.putObject("virus_realtime")
                .put("enabled",((Number)virus.get(0).get("realtime_enabled")).intValue()==1)
                .put("action",String.valueOf(virus.get(0).get("realtime_action")));
        ArrayNode whitelist = root.putArray("virus_whitelist");
        for (Map<String, Object> entry : jdbc.queryForList("SELECT type, value FROM t_virus_whitelist ORDER BY id")) {
            whitelist.addObject().put("type", (String) entry.get("type")).put("value", (String) entry.get("value"));
        }
        List<Map<String, Object>> rules = jdbc.queryForList(
                "SELECT rule_id, CAST(match AS TEXT) AS match, CAST(actions AS TEXT) AS actions, enabled FROM t_protect_rule " +
                        "WHERE rule_id IN ('PR-0010', 'PR-0011')");
        Map<String, Map<String, Object>> byId = new java.util.HashMap<>();
        for (Map<String, Object> r : rules) {
            byId.put((String) r.get("rule_id"), r);
        }
        Map<String, Object> decoyRule = byId.get("PR-0010");
        Map<String, Object> rateRule = byId.get("PR-0011");
        List<Map<String, Object>> protectionRules = jdbc.queryForList(
                "SELECT rule_id, name, type, CAST(match AS TEXT) AS match, CAST(actions AS TEXT) AS actions, severity, enabled " +
                        "FROM t_protect_rule WHERE type IN ('process', 'file_integrity', 'login') ORDER BY rule_id");
        if (decoyRule == null && rateRule == null && protectionRules.isEmpty()) {
            return JsonUtils.write(root);
        }

        ObjectNode decoy = MAPPER.createObjectNode();
        boolean decoyEnabled = decoyRule != null && DatabaseDialect.readBoolean(decoyRule.get("enabled"));
        boolean rateEnabled = rateRule != null && DatabaseDialect.readBoolean(rateRule.get("enabled"));
        decoy.put("enabled", decoyEnabled);
        decoy.put("rate_enabled", rateEnabled);
        try {
            if (decoyRule != null) {
                JsonNode match = MAPPER.readTree((String) decoyRule.get("match"));
                copyTextArray(match, "dirs", decoy.putArray("dirs"));
                if (match.hasNonNull("count_per_dir")) decoy.put("count_per_dir", match.get("count_per_dir").asInt());
                copyTextArray(match, "exclude_exes", decoy.putArray("exclude_exes"));
                decoy.put("response", responseOf((String) decoyRule.get("actions")));
            } else {
                decoy.put("response", "alert_only");
            }
            if (rateRule != null) {
                JsonNode match = MAPPER.readTree((String) rateRule.get("match"));
                if (match.hasNonNull("rate_window_sec")) decoy.put("rate_window_sec", match.get("rate_window_sec").asInt());
                if (match.hasNonNull("rate_threshold")) decoy.put("rate_threshold", match.get("rate_threshold").asInt());
                if (match.hasNonNull("ext_change_ratio")) decoy.put("ext_change_ratio", match.get("ext_change_ratio").asDouble());
                decoy.put("rate_response", responseOf((String) rateRule.get("actions")));
            } else {
                decoy.put("rate_response", "alert_only");
            }
        } catch (Exception e) {
            log.warn("策略快照聚合失败，使用空快照", e);
            return "{}";
        }
        root.set("decoy", decoy);
        ArrayNode process = root.putArray("process_rules");
        ArrayNode files = root.putArray("file_rules");
        ArrayNode logins = root.putArray("login_rules");
        for (Map<String, Object> rule : protectionRules) {
            try {
                ArrayNode target = switch ((String) rule.get("type")) {
                    case "file_integrity" -> files;
                    case "login" -> logins;
                    default -> process;
                };
                ObjectNode out = target.addObject();
                out.put("id", (String) rule.get("rule_id"));
                out.put("name", (String) rule.get("name"));
                out.put("severity", ((Number) rule.get("severity")).intValue());
                out.put("enabled", DatabaseDialect.readBoolean(rule.get("enabled")));
                out.set("match", MAPPER.readTree((String) rule.get("match")));
                out.set("actions", MAPPER.readTree((String) rule.get("actions")));
            } catch (Exception e) {
                log.warn("跳过无效 EDR 进程规则: rule={}", rule.get("rule_id"), e);
            }
        }
        return JsonUtils.write(root);
    }

    /** actions（JSONB 数组）→ 响应级别（与 Web levelActions 映射互逆） */
    private String responseOf(String actionsJson) {
        try {
            JsonNode arr = MAPPER.readTree(actionsJson);
            boolean isolate = false, kill = false;
            for (JsonNode a : arr) {
                if ("isolate_host".equals(a.asText())) isolate = true;
                if ("kill".equals(a.asText())) kill = true;
            }
            if (isolate) return "kill_and_isolate";
            if (kill) return "kill";
        } catch (Exception ignored) {
        }
        return "alert_only";
    }

    private void copyTextArray(JsonNode from, String field, ArrayNode to) {
        if (from.has(field) && from.get(field).isArray()) {
            from.get(field).forEach(n -> to.add(n.asText()));
        }
    }

    /** 即时推送在线 Agent（status=1 在线；PENDING 兜底：上线心跳版本落后自动触发） */
    private RebuildResult pushToOnlineAgents(Long issuedBy, String version, String content) {
        List<String> online = jdbc.queryForList(
                "SELECT agent_id FROM t_agent WHERE status = 1 ORDER BY agent_id", String.class);
        List<String> commandIds = new java.util.ArrayList<>(online.size());
        String batchId = null;
        if (!online.isEmpty()) {
            try (var batch = commandService.openBatch(online.size(), true)) {
                if (batch != null) {
                    batchId = batch.batchId();
                }
                for (String agentId : online) {
                    String cmdId = commandService.dispatchPolicySync(agentId, version, content, issuedBy);
                    if (cmdId != null && !cmdId.isBlank()) {
                        commandIds.add(cmdId);
                    }
                }
            }
        }
        log.info("策略热下发: version={} batch_id={} 在线推送 {} 台 issued_by={}", version, batchId, online.size(), issuedBy);
        return new RebuildResult(version, batchId, List.copyOf(commandIds), commandIds.size());
    }
}
