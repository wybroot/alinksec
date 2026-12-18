package com.alinksec.service.protect;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.RptHeartbeat;
import com.alinksec.service.baseline.ScapReadiness;
import com.alinksec.service.virus.ClamavService;
import com.alinksec.service.virus.YaraService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.*;

/**
 * Per-host, per-engine, and per-rule runtime protection coverage.
 * Policy saves or the host {@code protect_enabled} flag never substitute
 * for authenticated runtime evidence.
 */
@Service
public class ProtectionStatusService {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Set<String> APPLY_STATES = Set.of("default", "applied", "failed");
    private static final Set<String> ENGINE_KEYS = Set.of("process", "file_tamper", "login", "decoy");
    private static final Set<String> ENGINE_STATES = Set.of("ready", "degraded", "disabled", "unsupported", "unavailable");
    private static final Set<String> ENGINE_ACTIONS = Set.of("none", "alert_only", "kill", "isolate_only", "kill_and_isolate", "restore", "block_ip");
    private static final Set<String> ENGINE_ISSUES = Set.of(
            "", "no_enabled_rules", "events_dropped", "fallback_polling", "unsupported_os",
            "no_watched_files", "firewall_reset_pending", "decoy_disabled", "no_decoys_deployed",
            "writer_evidence_unavailable",
            "auth_log_unavailable", "auth_log_missing", "auth_log_unreadable",
            "auth_log_not_regular", "auth_log_cursor_invalid",
            "auth_log_delivery_blocked", "auth_log_partial_delivery_blocked",
            "auth_log_stalled", "auth_log_partial_stalled");
    private static final Set<String> FILTER_STATES = Set.of(
            "all", "effective", "outdated", "failed", "offline", "unsupported", "degraded", "stale", "unknown", "unavailable", "disabled");
    private static final long MAX_TIMESTAMP_MS = 4102444800000L;

    private final JdbcTemplate jdbc;

    public ProtectionStatusService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public void heartbeat(String agentId, RptHeartbeat hb) {
        int contract = hb.getProtectionStatusContract() == 1 ? 1 : 0;
        String data = "{}";
        if (contract == 1) {
            if (hb.getProtectionStatus().length() > 8192) {
                throw new IllegalArgumentException("Protection status too large");
            }
            var input = JsonUtils.read(hb.getProtectionStatus());
            if (!input.isObject()) {
                throw new IllegalArgumentException("Invalid protection status payload");
            }
            long observedAt = requireBoundedLong(input.path("observed_at"), MAX_TIMESTAMP_MS, "observed_at");
            long applyAt = requireBoundedLong(input.path("apply_at"), MAX_TIMESTAMP_MS, "apply_at");
            String policyVersion = requireToken(input.path("policy_version"), 32, true, "policy_version");
            String applyState = input.path("apply_state").asText();
            if (!APPLY_STATES.contains(applyState)) {
                throw new IllegalArgumentException("Invalid protection apply_state");
            }
            String applyVersion = requireToken(input.path("apply_version"), 32, true, "apply_version");
            String applyError = input.path("apply_error").asText("");
            if (!input.path("apply_error").isMissingNode() && !input.path("apply_error").isTextual()) {
                throw new IllegalArgumentException("Invalid protection apply_error");
            }
            if (applyError.length() > 128 || applyError.codePoints().anyMatch(Character::isISOControl)) {
                throw new IllegalArgumentException("Invalid protection apply_error");
            }

            JsonNode enginesIn = input.path("engines");
            if (!enginesIn.isObject() || enginesIn.size() > 8) {
                throw new IllegalArgumentException("Invalid protection engines");
            }
            ObjectNode enginesOut = MAPPER.createObjectNode();
            for (String key : ENGINE_KEYS) {
                JsonNode eng = enginesIn.path(key);
                if (!eng.isObject()) {
                    throw new IllegalArgumentException("Missing protection engine: " + key);
                }
                String state = eng.path("state").asText();
                String action = eng.path("action").asText();
                String issue = eng.path("issue").asText("");
                String dependency = requireToken(eng.path("dependency"), 64, true, "dependency");
                if (!ENGINE_STATES.contains(state) || !ENGINE_ACTIONS.contains(action) || !ENGINE_ISSUES.contains(issue)) {
                    throw new IllegalArgumentException("Invalid protection engine state/action/issue for " + key);
                }
                long enabledRules = requireBoundedLong(eng.path("enabled_rules"), 1000000L, "enabled_rules");
                long totalRules = requireBoundedLong(eng.path("total_rules"), 1000000L, "total_rules");
                long coverageCount = requireBoundedLong(eng.path("coverage_count"), 1000000L, "coverage_count");
                JsonNode activeNode = eng.path("active_rule_ids");
                if (!activeNode.isArray() || activeNode.size() > 64) {
                    throw new IllegalArgumentException("Invalid active_rule_ids for " + key);
                }
                ArrayNode activeOut = MAPPER.createArrayNode();
                for (JsonNode idNode : activeNode) {
                    String id = requireToken(idNode, 64, false, "rule_id");
                    activeOut.add(id);
                }
                ObjectNode ruleActionsOut = parseRuleMap(eng.path("rule_actions"), ENGINE_ACTIONS, "Invalid rule_actions for " + key);
                ObjectNode ruleStatesOut = parseRuleMap(eng.path("rule_states"), ENGINE_STATES, "Invalid rule_states for " + key);
                ObjectNode engOut = MAPPER.createObjectNode();
                engOut.put("state", state);
                engOut.put("action", action);
                engOut.put("dependency", dependency);
                engOut.put("issue", issue);
                engOut.put("enabled_rules", enabledRules);
                engOut.put("total_rules", totalRules);
                engOut.put("coverage_count", coverageCount);
                engOut.set("active_rule_ids", activeOut);
                if (ruleActionsOut != null) {
                    engOut.set("rule_actions", ruleActionsOut);
                }
                if (ruleStatesOut != null) {
                    engOut.set("rule_states", ruleStatesOut);
                }
                enginesOut.set(key, engOut);
            }

            ObjectNode output = MAPPER.createObjectNode();
            output.put("observed_at", observedAt);
            output.put("policy_version", policyVersion);
            output.put("apply_state", applyState);
            output.put("apply_version", applyVersion);
            output.put("apply_error", applyError);
            output.put("apply_at", applyAt);
            output.set("engines", enginesOut);
            data = output.toString();
        }
        jdbc.update("""
                INSERT INTO t_protection_status(agent_id, contract, coverage, observed_at) VALUES(?,?,?,?)
                ON CONFLICT(agent_id) DO UPDATE SET contract=excluded.contract, coverage=excluded.coverage, observed_at=excluded.observed_at
                """, agentId, contract, data, System.currentTimeMillis());
    }

    private static ObjectNode parseRuleMap(JsonNode node, Set<String> allowedValues, String errorPrefix) {
        if (node.isMissingNode() || node.isNull()) {
            return null;
        }
        if (!node.isObject() || node.size() > 64) {
            throw new IllegalArgumentException(errorPrefix);
        }
        ObjectNode out = MAPPER.createObjectNode();
        var fields = node.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            String ruleId = requireToken(MAPPER.getNodeFactory().textNode(entry.getKey()), 64, false, "rule_id");
            JsonNode valNode = entry.getValue();
            if (!valNode.isTextual() || !allowedValues.contains(valNode.asText())) {
                throw new IllegalArgumentException(errorPrefix + ": " + ruleId);
            }
            out.put(ruleId, valNode.asText());
        }
        return out;
    }

    private static long requireBoundedLong(JsonNode node, long max, String field) {
        if (!node.isIntegralNumber() || !node.canConvertToLong()) {
            throw new IllegalArgumentException("Invalid protection counter: " + field);
        }
        long value = node.asLong();
        if (value < 0 || value > max) {
            throw new IllegalArgumentException("Out of bounds protection counter: " + field);
        }
        return value;
    }

    private static String requireToken(JsonNode node, int maxLen, boolean allowEmpty, String field) {
        if (node.isMissingNode()) {
            if (allowEmpty) return "";
            throw new IllegalArgumentException("Missing protection field: " + field);
        }
        if (!node.isTextual()) {
            throw new IllegalArgumentException("Invalid protection text field: " + field);
        }
        String text = node.asText();
        if (text.isEmpty()) {
            if (allowEmpty) return "";
            throw new IllegalArgumentException("Empty protection field: " + field);
        }
        if (text.length() > maxLen || !text.matches("[A-Za-z0-9._:-]+")) {
            throw new IllegalArgumentException("Invalid protection token: " + field);
        }
        return text;
    }

    /**
     * Classifies one of the 4 core guard engines from authenticated runtime telemetry.
     * Unreported rows (contract == null) stay {@code unknown} (or {@code offline}) and never
     * infer readiness from {@code protect_enabled}.
     */
    public static String engineState(String engineKey, Map<String, Object> row, String expectedPolicyVersion, long now) {
        int status = ((Number) row.get("status")).intValue();
        if (status == 0) return "unknown";
        if (status != 1) return "offline";
        if (row.get("contract") == null) return "unknown";
        int contract = ((Number) row.get("contract")).intValue();
        if (contract != 1) return "unsupported";
        long seen = row.get("observed_at") instanceof Number n ? n.longValue() : 0;
        if (now - seen > 90_000 || seen > now + 30_000) return "stale";
        var cov = JsonUtils.read(row.get("coverage") == null ? "{}" : row.get("coverage").toString());
        long probe = cov.path("observed_at").asLong(0);
        if (probe == 0 || now - probe > 90_000 || probe > now + 30_000) return "stale";
        String applyState = cov.path("apply_state").asText("default");
        if ("failed".equals(applyState)) return "failed";
        String reportedVersion = cov.path("policy_version").asText("");
        if (expectedPolicyVersion != null && !expectedPolicyVersion.isBlank() && !expectedPolicyVersion.equals(reportedVersion)) {
            return "outdated";
        }
        JsonNode eng = cov.path("engines").path(engineKey);
        if (!eng.isObject()) return "unknown";
        String state = eng.path("state").asText("unknown");
        return state.isBlank() ? "unknown" : state;
    }

    public String currentExpectedVersion() {
        var rows = jdbc.queryForList("SELECT version FROM t_policy_state WHERE id = 1");
        if (rows.isEmpty() || rows.get(0).get("version") == null) return "";
        return "v" + ((Number) rows.get(0).get("version")).longValue();
    }

    public Map<String, Object> coverage(int page, int pageSize, String keyword, String stateFilter) {
        if (page < 1 || page > 100000 || pageSize < 1 || pageSize > 100) {
            throw new IllegalArgumentException("invalid pagination");
        }
        String filter = (stateFilter == null || stateFilter.isBlank()) ? "all" : stateFilter.trim().toLowerCase(Locale.ROOT);
        if (!FILTER_STATES.contains(filter)) {
            throw new IllegalArgumentException("invalid state filter");
        }
        String kw = keyword == null ? "" : keyword.trim().toLowerCase(Locale.ROOT);
        long now = System.currentTimeMillis();
        String expectedVersion = currentExpectedVersion();

        var rules = jdbc.queryForList("""
                SELECT rule_id, name, type, CAST(match AS TEXT) AS match, CAST(actions AS TEXT) AS actions, enabled, version
                FROM t_protect_rule
                ORDER BY (type = 'decoy') DESC, (type = 'ransom_behavior') DESC, rule_id
                """);

        var latestPolicySyncByAgent = new HashMap<String, Map<String, Object>>();
        for (var cmdRow : jdbc.queryForList("""
                SELECT c.agent_id, c.cmd_id, c.status, CAST(c.result AS TEXT) AS result
                FROM t_command c
                INNER JOIN (
                    SELECT agent_id, MAX(id) AS max_id FROM t_command WHERE type = 'policy_sync' GROUP BY agent_id
                ) m ON c.id = m.max_id
                """)) {
            latestPolicySyncByAgent.put(String.valueOf(cmdRow.get("agent_id")), cmdRow);
        }

        StringBuilder hostSql = new StringBuilder("""
                SELECT a.agent_id, a.hostname, a.ip, a.os_type, a.agent_version, a.status,
                       a.protect_enabled, a.policy_version, a.last_heartbeat,
                       ps.contract AS ps_contract, ps.coverage AS ps_coverage, ps.observed_at AS ps_observed_at,
                       fw.contract AS fw_contract, fw.coverage AS fw_coverage, fw.observed_at AS fw_observed_at,
                       wl.contract AS wl_contract, wl.coverage AS wl_coverage, wl.observed_at AS wl_observed_at,
                       ca.contract AS ca_contract, ca.coverage AS ca_coverage, ca.observed_at AS ca_observed_at,
                       ya.contract AS ya_contract, ya.coverage AS ya_coverage, ya.observed_at AS ya_observed_at,
                       sc.contract AS sc_contract, sc.coverage AS sc_coverage, sc.observed_at AS sc_observed_at
                FROM t_agent a
                LEFT JOIN t_protection_status ps ON ps.agent_id = a.agent_id
                LEFT JOIN t_file_watch_status fw ON fw.agent_id = a.agent_id
                LEFT JOIN t_windows_login_status wl ON wl.agent_id = a.agent_id
                LEFT JOIN t_clamav_status ca ON ca.agent_id = a.agent_id
                LEFT JOIN t_yara_status ya ON ya.agent_id = a.agent_id
                LEFT JOIN t_scap_status sc ON sc.agent_id = a.agent_id
                WHERE a.deleted = FALSE AND a.status <> 4
                """);
        var args = new ArrayList<Object>();
        if (!kw.isEmpty()) {
            hostSql.append(" AND (LOWER(a.hostname) LIKE ? OR LOWER(COALESCE(a.ip,'')) LIKE ? OR LOWER(a.agent_id) LIKE ?)");
            String like = "%" + kw + "%";
            args.add(like);
            args.add(like);
            args.add(like);
        }
        hostSql.append(" ORDER BY a.hostname, a.agent_id");

        var hostRows = jdbc.queryForList(hostSql.toString(), args.toArray());
        var evaluated = new ArrayList<Map<String, Object>>(hostRows.size());
        var summaryCounts = new TreeMap<String, Long>();

        for (var row : hostRows) {
            Map<String, Object> item = evaluateHost(row, rules, latestPolicySyncByAgent.get(String.valueOf(row.get("agent_id"))), expectedVersion, now);
            String overallState = String.valueOf(item.get("overall_state"));
            summaryCounts.merge(overallState, 1L, Long::sum);
            if ("all".equals(filter) || filter.equals(overallState)) {
                evaluated.add(item);
            }
        }

        int total = evaluated.size();
        int fromIndex = Math.min((page - 1) * pageSize, total);
        int toIndex = Math.min(fromIndex + pageSize, total);
        List<Map<String, Object>> pageItems = evaluated.subList(fromIndex, toIndex);

        var summary = new LinkedHashMap<String, Object>();
        summary.put("hosts_total", hostRows.size());
        summary.put("effective_hosts", summaryCounts.getOrDefault("effective", 0L));
        summary.put("degraded_hosts", summaryCounts.getOrDefault("degraded", 0L));
        summary.put("outdated_hosts", summaryCounts.getOrDefault("outdated", 0L));
        summary.put("failed_hosts", summaryCounts.getOrDefault("failed", 0L));
        summary.put("offline_hosts", summaryCounts.getOrDefault("offline", 0L));
        summary.put("unsupported_hosts", summaryCounts.getOrDefault("unsupported", 0L));
        summary.put("stale_hosts", summaryCounts.getOrDefault("stale", 0L));
        summary.put("unknown_hosts", summaryCounts.getOrDefault("unknown", 0L));
        summary.put("counts", summaryCounts);

        var out = new LinkedHashMap<String, Object>();
        out.put("expected_policy_version", expectedVersion);
        out.put("rules_total", rules.size());
        out.put("summary", summary);
        out.put("items", pageItems);
        out.put("total", total);
        out.put("page", page);
        out.put("page_size", pageSize);
        return out;
    }

    private Map<String, Object> evaluateHost(
            Map<String, Object> row,
            List<Map<String, Object>> rules,
            Map<String, Object> latestSync,
            String expectedVersion,
            long now) {
        String agentId = String.valueOf(row.get("agent_id"));
        int status = ((Number) row.get("status")).intValue();
        int osType = ((Number) row.get("os_type")).intValue();
        boolean protectEnabled = row.get("protect_enabled") instanceof Boolean b ? b : ((Number) row.get("protect_enabled")).intValue() == 1;
        String hbPolicyVersion = row.get("policy_version") == null ? "" : String.valueOf(row.get("policy_version"));

        Integer psContract = row.get("ps_contract") instanceof Number n ? n.intValue() : null;
        String psCoverageRaw = row.get("ps_coverage") == null ? "{}" : String.valueOf(row.get("ps_coverage"));
        long psObservedAt = row.get("ps_observed_at") instanceof Number n ? n.longValue() : 0L;
        JsonNode psCov = JsonUtils.read(psCoverageRaw);

        String reportedVersion = (psContract != null && psContract == 1)
                ? psCov.path("policy_version").asText("")
                : hbPolicyVersion;
        String rawApplyState = (psContract != null && psContract == 1)
                ? psCov.path("apply_state").asText("default")
                : "default";
        String applyVersion = (psContract != null && psContract == 1)
                ? psCov.path("apply_version").asText("")
                : "";
        String applyError = (psContract != null && psContract == 1)
                ? psCov.path("apply_error").asText("")
                : "";

        Integer lastSyncStatus = latestSync != null && latestSync.get("status") instanceof Number n ? n.intValue() : null;
        String lastSyncMessage = extractCommandMessage(latestSync);
        boolean syncCommandFailed = lastSyncStatus != null && (lastSyncStatus == 5 || lastSyncStatus == 6)
                && !expectedVersion.isBlank() && !expectedVersion.equals(reportedVersion);

        String policyApplyState;
        if (status == 0) {
            policyApplyState = "unknown";
        } else if (status != 1) {
            policyApplyState = "offline";
        } else if ("failed".equals(rawApplyState)) {
            policyApplyState = "failed";
        } else if (syncCommandFailed) {
            policyApplyState = "failed";
            if (applyError.isEmpty()) {
                applyError = lastSyncMessage;
            }
        } else if (!expectedVersion.isBlank() && !expectedVersion.equals(reportedVersion)) {
            policyApplyState = "outdated";
        } else if (psContract != null && psContract == 1) {
            policyApplyState = "applied";
        } else {
            policyApplyState = "unsupported";
        }
        boolean policyInSync = !expectedVersion.isBlank()
                && expectedVersion.equals(reportedVersion)
                && !"failed".equals(policyApplyState);

        var psRow = new HashMap<String, Object>();
        psRow.put("status", status);
        psRow.put("contract", psContract);
        psRow.put("coverage", psCoverageRaw);
        psRow.put("observed_at", psObservedAt);

        var activeRuleIdsByEngine = new HashMap<String, Set<String>>();
        var ruleActionsByEngine = new HashMap<String, Map<String, String>>();
        var ruleStatesByEngine = new HashMap<String, Map<String, String>>();
        var engines = new ArrayList<Map<String, Object>>(9);

        for (var def : List.of(
                List.of("process", "恶意进程防护"),
                List.of("file_tamper", "关键文件防篡改"),
                List.of("login", "Linux 登录防护"),
                List.of("decoy", "勒索诱饵与行为防护"))) {
            String key = def.get(0);
            String state = engineState(key, psRow, expectedVersion, now);
            if (syncCommandFailed && "outdated".equals(state)) {
                state = "failed";
            }
            JsonNode engNode = psCov.path("engines").path(key);
            var activeIds = new LinkedHashSet<String>();
            if (engNode.path("active_rule_ids").isArray()) {
                for (JsonNode idNode : engNode.path("active_rule_ids")) {
                    activeIds.add(idNode.asText());
                }
            }
            activeRuleIdsByEngine.put(key, activeIds);
            ruleActionsByEngine.put(key, readStringMap(engNode.path("rule_actions")));
            ruleStatesByEngine.put(key, readStringMap(engNode.path("rule_states")));

            boolean applicable = switch (key) {
                case "login" -> osType == 1;
                case "file_tamper" -> osType == 1 || engNode.path("total_rules").asLong(0) > 0;
                default -> true;
            };
            boolean effective = applicable && "ready".equals(state);
            engines.add(buildEngineItem(
                    key, def.get(1), applicable, effective, state,
                    expectedVersion, reportedVersion,
                    engNode.path("action").asText("none"),
                    engNode.path("dependency").asText(""),
                    engNode.path("issue").asText(""),
                    engNode.path("coverage_count").asLong(0),
                    psObservedAt));
        }

        // 5 independent runtime engines
        engines.add(evalRuntimeEngine("file_watch", "文件事件监控", true, status,
                row.get("fw_contract"), row.get("fw_coverage"), row.get("fw_observed_at"),
                FileWatchService::state, now, expectedVersion, reportedVersion));
        engines.add(evalRuntimeEngine("windows_login", "Windows 登录采集", osType == 2, status,
                row.get("wl_contract"), row.get("wl_coverage"), row.get("wl_observed_at"),
                WindowsLoginService::state, now, expectedVersion, reportedVersion));
        engines.add(evalRuntimeEngine("clamav", "ClamAV 扫描引擎", true, status,
                row.get("ca_contract"), row.get("ca_coverage"), row.get("ca_observed_at"),
                ClamavService::state, now, expectedVersion, reportedVersion));
        engines.add(evalRuntimeEngine("yara", "YARA 扫描引擎", true, status,
                row.get("ya_contract"), row.get("ya_coverage"), row.get("ya_observed_at"),
                YaraService::state, now, expectedVersion, reportedVersion));
        engines.add(evalRuntimeEngine("scap", "SCAP 核查引擎", true, status,
                row.get("sc_contract"), row.get("sc_coverage"), row.get("sc_observed_at"),
                ScapReadiness::state, now, expectedVersion, reportedVersion));

        var engineByKey = new LinkedHashMap<String, Map<String, Object>>();
        int applicableCount = 0;
        int effectiveCount = 0;
        for (var eng : engines) {
            engineByKey.put(String.valueOf(eng.get("key")), eng);
            if (Boolean.TRUE.equals(eng.get("applicable"))) {
                applicableCount++;
                if (Boolean.TRUE.equals(eng.get("effective"))) {
                    effectiveCount++;
                }
            }
        }

        JsonNode wlCov = JsonUtils.read(row.get("wl_coverage") == null ? "{}" : String.valueOf(row.get("wl_coverage")));
        var evaluatedRules = new ArrayList<Map<String, Object>>(rules.size());
        for (var rule : rules) {
            evaluatedRules.add(evaluateRule(rule, osType, status, policyApplyState, policyInSync,
                    expectedVersion, reportedVersion, engineByKey, activeRuleIdsByEngine,
                    ruleActionsByEngine, ruleStatesByEngine, wlCov));
        }

        String overallState = computeOverallHostState(status, policyApplyState, psContract, engines);

        var item = new LinkedHashMap<String, Object>();
        item.put("agent_id", agentId);
        item.put("hostname", row.get("hostname"));
        item.put("ip", row.get("ip"));
        item.put("os_type", osType);
        item.put("agent_version", row.get("agent_version"));
        item.put("status", status);
        item.put("protect_enabled", protectEnabled);
        item.put("expected_policy_version", expectedVersion);
        item.put("applied_policy_version", reportedVersion);
        item.put("policy_in_sync", policyInSync);
        item.put("policy_apply_state", policyApplyState);
        item.put("policy_apply_version", applyVersion);
        item.put("policy_apply_error", applyError);
        item.put("last_sync_status", lastSyncStatus);
        item.put("last_sync_message", lastSyncMessage);
        item.put("protection_contract", psContract == null ? 0 : psContract);
        item.put("observed_at", psObservedAt);
        item.put("effective_engines", effectiveCount);
        item.put("applicable_engines", applicableCount);
        item.put("overall_state", overallState);
        item.put("engines", engines);
        item.put("rules", evaluatedRules);
        return item;
    }

    private static Map<String, Object> evalRuntimeEngine(
            String key, String name, boolean applicable, int hostStatus,
            Object contractObj, Object coverageObj, Object observedObj,
            java.util.function.BiFunction<Map<String, Object>, Long, String> classifier,
            long now, String expectedVersion, String reportedVersion) {
        if (!applicable) {
            return buildEngineItem(key, name, false, false, "not_applicable", expectedVersion, reportedVersion, "none", "os_not_applicable", "", 0L, 0L);
        }
        String covRaw = coverageObj == null ? "{}" : String.valueOf(coverageObj);
        long obsAt = observedObj instanceof Number n ? n.longValue() : 0L;
        String state;
        if (hostStatus == 0) {
            state = "unknown";
        } else if (hostStatus != 1) {
            state = "offline";
        } else if (contractObj == null) {
            state = "unknown";
        } else {
            var r = new HashMap<String, Object>();
            r.put("status", hostStatus);
            r.put("contract", contractObj);
            r.put("coverage", covRaw);
            r.put("observed_at", obsAt);
            state = classifier.apply(r, now);
        }
        JsonNode detail = JsonUtils.read(covRaw);
        if ("file_watch".equals(key) && "watching".equals(state)) {
            state = detail.path("roots").asLong() > 0 && detail.path("watches").asLong() > 0 ? "ready" : "unavailable";
        } else if ("windows_login".equals(key) && "polling".equals(state)) {
            state = detail.path("audit_success").asBoolean() && detail.path("audit_failure").asBoolean() ? "ready" : "degraded";
        } else if ("scap".equals(key) && "running".equals(state)) {
            state = "ready";
        }
        String issue = detail.path("issue").asText("");
        if (issue.isEmpty()) issue = detail.path("last_issue").asText("");
        if (issue.isEmpty()) issue = detail.path("recovery_issue").asText("");
        String dependency = detail.path("backend").asText("");
        if (dependency.isEmpty()) dependency = detail.path("version").asText("");
        long coverageCount = switch (key) {
            case "file_watch" -> detail.path("watches").asLong(0);
            case "windows_login" -> detail.path("rules").asLong(0);
            case "clamav", "yara" -> detail.path("scans").asLong(0);
            default -> 0L;
        };
        String action = switch (key) {
            case "windows_login" -> "ready".equals(state) || "degraded".equals(state)
                    ? (detail.path("active_blocks").asLong(0) > 0 ? "block_ip" : "alert_only")
                    : "none";
            case "file_watch" -> "ready".equals(state) || "degraded".equals(state) ? "watch" : "none";
            default -> "ready".equals(state) ? "scan_ready" : "none";
        };
        return buildEngineItem(key, name, true, "ready".equals(state), state, expectedVersion, reportedVersion,
                action, dependency, issue, coverageCount, obsAt);
    }

    private static Map<String, Object> buildEngineItem(
            String key, String name, boolean applicable, boolean effective, String state,
            String expectedVersion, String appliedVersion, String appliedAction,
            String dependency, String issue, long coverageCount, long observedAt) {
        var map = new LinkedHashMap<String, Object>();
        map.put("key", key);
        map.put("name", name);
        map.put("applicable", applicable);
        map.put("effective", effective);
        map.put("state", state);
        map.put("expected_version", expectedVersion);
        map.put("applied_version", appliedVersion);
        map.put("applied_action", appliedAction);
        map.put("dependency", dependency);
        map.put("issue", issue);
        map.put("coverage_count", coverageCount);
        map.put("observed_at", observedAt);
        return map;
    }

    private static Map<String, String> readStringMap(JsonNode node) {
        if (!node.isObject() || node.isEmpty()) {
            return Map.of();
        }
        var out = new HashMap<String, String>(node.size());
        var fields = node.fields();
        while (fields.hasNext()) {
            var entry = fields.next();
            if (entry.getValue().isTextual()) {
                out.put(entry.getKey(), entry.getValue().asText());
            }
        }
        return out;
    }

    private static Map<String, Object> evaluateRule(
            Map<String, Object> rule, int osType, int hostStatus, String policyApplyState,
            boolean policyInSync, String expectedVersion, String reportedVersion,
            Map<String, Map<String, Object>> engineByKey,
            Map<String, Set<String>> activeRuleIdsByEngine,
            Map<String, Map<String, String>> ruleActionsByEngine,
            Map<String, Map<String, String>> ruleStatesByEngine,
            JsonNode wlCov) {
        String ruleId = String.valueOf(rule.get("rule_id"));
        String type = String.valueOf(rule.get("type"));
        boolean expectedEnabled = rule.get("enabled") instanceof Boolean b ? b : ((Number) rule.get("enabled")).intValue() == 1;
        long ruleVersion = rule.get("version") instanceof Number n ? n.longValue() : 1L;
        JsonNode match = JsonUtils.read(String.valueOf(rule.get("match")));
        JsonNode actions = JsonUtils.read(String.valueOf(rule.get("actions")));

        String engineKey = switch (type) {
            case "process" -> "process";
            case "file_integrity" -> "file_tamper";
            case "login" -> match.path("windows_contract").asInt() == 1 ? "windows_login" : "login";
            default -> "decoy";
        };
        boolean applicable = isRuleApplicable(engineKey, match, osType);
        Map<String, Object> eng = engineByKey.get(engineKey);
        String engState = eng == null ? "unknown" : String.valueOf(eng.get("state"));

        boolean activeOnHost = false;
        if (applicable && expectedEnabled) {
            if ("windows_login".equals(engineKey)) {
                activeOnHost = ("ready".equals(engState) || "degraded".equals(engState))
                        && wlCov.path("rules").asLong(0) > 0;
            } else {
                activeOnHost = activeRuleIdsByEngine.getOrDefault(engineKey, Set.of()).contains(ruleId);
            }
        }

        String state;
        String effectiveAction = "none";
        if (!applicable) {
            state = "not_applicable";
        } else if (hostStatus == 0) {
            state = "unknown";
        } else if (hostStatus != 1) {
            state = "offline";
        } else if (!expectedEnabled) {
            state = "disabled";
        } else if ("failed".equals(policyApplyState)) {
            state = "failed";
        } else if (!policyInSync) {
            state = "outdated";
        } else if ("unsupported".equals(engState) || "stale".equals(engState) || "unknown".equals(engState)) {
            state = engState;
        } else if (activeOnHost && ("ready".equals(engState) || "degraded".equals(engState)
                || ("unavailable".equals(engState) && ruleStatesByEngine.getOrDefault(engineKey, Map.of()).containsKey(ruleId)))) {
            String resolvedState = ruleStatesByEngine.getOrDefault(engineKey, Map.of()).getOrDefault(ruleId, engState);
            Map<String, String> engineRuleActions = ruleActionsByEngine.getOrDefault(engineKey, Map.of());
            String defaultAction = eng == null ? "none" : String.valueOf(eng.get("applied_action"));
            String resolvedAction;
            if (engineRuleActions.containsKey(ruleId)) {
                resolvedAction = engineRuleActions.get(ruleId);
            } else if ("windows_login".equals(engineKey)
                    || activeRuleIdsByEngine.getOrDefault(engineKey, Set.of()).size() <= 1
                    || "none".equals(defaultAction)
                    || "alert_only".equals(defaultAction)) {
                resolvedAction = defaultAction;
            } else {
                // Multi-rule engines without per-rule action telemetry cannot infer individual rule actions from the strongest engine summary.
                resolvedAction = "unknown";
            }
            if ("ready".equals(resolvedState)) {
                state = "effective";
                effectiveAction = resolvedAction;
            } else if ("degraded".equals(resolvedState)) {
                state = "degraded";
                effectiveAction = resolvedAction;
            } else {
                state = "unavailable".equals(resolvedState) || "disabled".equals(resolvedState) ? resolvedState : "unavailable";
            }
        } else {
            state = "unavailable".equals(engState) || "disabled".equals(engState) ? engState : "unavailable";
        }

        String issue = ("unavailable".equals(state) || "degraded".equals(state)) && eng != null
                ? String.valueOf(eng.getOrDefault("issue", ""))
                : "";

        var map = new LinkedHashMap<String, Object>();
        map.put("rule_id", ruleId);
        map.put("name", rule.get("name"));
        map.put("type", type);
        map.put("engine_key", engineKey);
        map.put("expected_version", ruleVersion);
        map.put("expected_policy_version", expectedVersion);
        map.put("applied_policy_version", reportedVersion);
        map.put("expected_enabled", expectedEnabled);
        map.put("expected_actions", JsonUtils.read(actions.toString(), Object.class));
        map.put("applicable", applicable);
        map.put("policy_synced", policyInSync);
        map.put("active_on_host", activeOnHost);
        map.put("effective_action", effectiveAction);
        map.put("state", state);
        map.put("issue", issue);
        return map;
    }

    private static boolean isRuleApplicable(String engineKey, JsonNode match, int osType) {
        if ("windows_login".equals(engineKey)) return osType == 2;
        if ("login".equals(engineKey)) return osType == 1;
        JsonNode platforms = match.path("platforms");
        if (platforms.isArray() && platforms.size() > 0) {
            String target = osType == 2 ? "windows" : osType == 1 ? "linux" : "";
            for (JsonNode p : platforms) {
                if (target.equals(p.asText())) return true;
            }
            return false;
        }
        return true;
    }

    private static String computeOverallHostState(
            int hostStatus, String policyApplyState, Integer psContract, List<Map<String, Object>> engines) {
        if (hostStatus == 0) return "unknown";
        if (hostStatus != 1) return "offline";
        if ("failed".equals(policyApplyState)) return "failed";
        if ("outdated".equals(policyApplyState)) return "outdated";
        if (psContract == null) return "unknown";
        if (psContract != 1) return "unsupported";

        boolean anyStale = false;
        boolean anyDegraded = false;
        boolean anyReady = false;
        for (var eng : engines) {
            if (!Boolean.TRUE.equals(eng.get("applicable"))) continue;
            String state = String.valueOf(eng.get("state"));
            if ("stale".equals(state) || "stalled".equals(state)) anyStale = true;
            else if ("degraded".equals(state) || "unavailable".equals(state) || "unsupported".equals(state)) anyDegraded = true;
            else if ("ready".equals(state)) anyReady = true;
        }
        if (anyStale) return "stale";
        if (anyDegraded) return "degraded";
        if (anyReady) return "effective";
        return "unknown";
    }

    private static String extractCommandMessage(Map<String, Object> cmdRow) {
        if (cmdRow == null || cmdRow.get("result") == null) return "";
        JsonNode res = JsonUtils.read(String.valueOf(cmdRow.get("result")));
        String msg = res.path("message").asText("");
        if (msg.isEmpty()) msg = res.path("reason").asText("");
        return msg.length() > 128 ? msg.substring(0, 128) : msg;
    }
}
