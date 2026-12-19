package com.alinksec.service.query;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 主机资产查询：t_agent 列表/详情 + t_asset_*（软件/端口/账号）。
 */
@Service
public class HostQueryService {

    private final JdbcTemplate jdbc;

    public HostQueryService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Map<String, Object> list(String keyword, Integer status, Integer isolationStatus,
                                    int page, int size) {
        return list(keyword, status, isolationStatus, null, page, size);
    }

    public Map<String, Object> list(String keyword, Integer status, Integer isolationStatus, Long groupId,
                                    int page, int size) {
        StringBuilder where = new StringBuilder(" WHERE a.status <> 4");
        List<Object> args = new ArrayList<>();
        if (keyword != null && !keyword.isBlank()) {
            where.append(" AND (LOWER(a.hostname) LIKE LOWER(?) OR LOWER(a.ip) LIKE LOWER(?) OR LOWER(a.agent_id) LIKE LOWER(?))");
            String pattern = "%" + keyword.trim() + "%";
            args.add(pattern);
            args.add(pattern);
            args.add(pattern);
        }
        if (status != null) {
            where.append(" AND a.status = ?");
            args.add(status);
        }
        if (isolationStatus != null) {
            where.append(" AND a.isolation_status = ?");
            args.add(isolationStatus);
        }
        if (groupId != null) {
            where.append(" AND a.group_id = ?");
            args.add(groupId);
        }
        String cond = where.toString();
        Long total = jdbc.queryForObject(
                "SELECT count(*) FROM t_agent a" + cond, Long.class,
                args.toArray());

        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(size);
        pageArgs.add(com.alinksec.common.web.PageBounds.offset(page,size));
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT a.agent_id, a.hostname, a.ip, a.os_type, a.os_version, a.kernel, a.arch,
                       a.group_id, g.name AS group_name,
                       a.agent_version, a.policy_version, a.maintenance_until, a.status, a.protect_enabled, a.last_heartbeat,
                       a.virus_execution_contract, a.virus_db_version, a.process_action_contract,
                       a.identity_contract, a.cert_serial,
                       a.isolation_status, a.isolation_command_id, a.isolation_error, a.isolation_updated_at, a.isolation_contract, a.isolation_automatic, a.isolation_lease_deadline,
                       (SELECT count(*) FROM t_asset_software s WHERE s.agent_id = a.agent_id) AS software_count,
                       (SELECT count(*) FROM t_asset_port p WHERE p.agent_id = a.agent_id) AS port_count,
                       (SELECT count(*) FROM t_asset_process p WHERE p.agent_id = a.agent_id) AS process_count,
                       (SELECT count(*) FROM t_asset_account c WHERE c.agent_id = a.agent_id) AS account_count,
                       (SELECT count(*) FROM t_asset_account c WHERE c.agent_id = a.agent_id AND c.risky = TRUE) AS risky_account_count,
                       (SELECT count(*) FROM t_asset_container c WHERE c.agent_id = a.agent_id) AS container_count,
                       (SELECT count(*) FROM t_alert ta WHERE ta.agent_id = a.agent_id AND ta.status IN (0,1)) AS alert_count,
                       (SELECT title FROM t_alert t2 WHERE t2.agent_id = a.agent_id
                        ORDER BY t2.last_time DESC LIMIT 1) AS last_event
                FROM t_agent a
                LEFT JOIN t_host_group g ON g.id = a.group_id
                """ + cond + "\n" + """
                ORDER BY a.status, a.hostname
                LIMIT ? OFFSET ?
                """, pageArgs.toArray());

        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    public Map<String, Object> detail(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT agent_id, hostname, ip, os_type, os_version, kernel, arch, agent_version,
                       machine_id, status, maintenance_until, protect_enabled, policy_version, last_heartbeat, created_at,
                       identity_contract, cert_serial, pending_cert_serial, cert_expires_at, cert_rotated_at, revoked_at, revoke_reason,
                       isolation_status, isolation_command_id, isolation_error, isolation_updated_at, isolation_contract, isolation_automatic, isolation_lease_deadline,
                       distro_id, distro_version, software_inventory_source, software_identity_error, package_repair_contract,virus_execution_contract,virus_db_version,
                       process_action_contract,
                       software_collection_status, software_collection_error, software_attempted_at, software_succeeded_at,
                       (SELECT count(*) FROM t_asset_software s WHERE s.agent_id = t_agent.agent_id) AS software_count,
                       (SELECT count(*) FROM t_asset_process p WHERE p.agent_id = t_agent.agent_id) AS process_count
                FROM t_agent WHERE agent_id = ? AND status <> 4
                """, agentId);
        if (rows.isEmpty()) {
            return null;
        }
        var result=rows.get(0);
        result.put("collections",jdbc.queryForList("SELECT category,sequence,status,error,collected_at,received_at,succeeded_sequence,succeeded_collected_at,succeeded_received_at FROM t_asset_collection_state WHERE agent_id=? ORDER BY category",agentId));
        result.put("latest_signature_update", latestSignatureUpdate(agentId));
        result.put("agent_resource", latestAgentResource(agentId));
        result.put("config_integrity", latestConfigIntegrity(agentId));
        result.put("recent_protect_actions", recentProtectActions(agentId));
        return result;
    }

    private Map<String, Object> latestSignatureUpdate(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT cmd_id, status, retry_count, created_at, sent_at, finished_at, CAST(result AS TEXT) AS result_json
                FROM t_command
                WHERE agent_id = ? AND type = 'signature_update'
                ORDER BY id DESC LIMIT 1
                """, agentId);
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> row = new HashMap<>(rows.get(0));
        Object raw = row.remove("result_json");
        if (raw != null) {
            try {
                var node = com.alinksec.common.util.JsonUtils.read(String.valueOf(raw));
                row.put("message", node.path("message").asText(node.path("reason").asText("")));
            } catch (RuntimeException ignored) {
                row.put("message", "");
            }
        }
        return row;
    }

    private Map<String, Object> latestAgentResource(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT CAST(detail AS TEXT) AS detail_json, last_time, action_taken
                FROM t_alert
                WHERE agent_id = ? AND event_type = 'self_defense' AND rule_id = 'agent-resources'
                ORDER BY last_time DESC, id DESC LIMIT 1
                """, agentId);
        Boolean commandPaused = latestManualPauseCommand(agentId);
        if (rows.isEmpty()) {
            if (Boolean.TRUE.equals(commandPaused)) {
                Map<String, Object> fallback = new HashMap<>();
                fallback.put("factor", 1);
                fallback.put("reason", "normal");
                fallback.put("sampling_ok", true);
                fallback.put("manual_paused", true);
                fallback.put("action_taken", "manual_pause_command");
                return fallback;
            }
            return null;
        }
        Map<String, Object> out = new HashMap<>();
        out.put("observed_at", rows.get(0).get("last_time"));
        out.put("action_taken", rows.get(0).get("action_taken"));
        boolean hasExplicitPause = false;
        Object raw = rows.get(0).get("detail_json");
        if (raw != null) {
            try {
                var node = com.alinksec.common.util.JsonUtils.read(String.valueOf(raw));
                if (node != null && node.isObject()) {
                    out.put("factor", node.path("factor").asInt(1));
                    out.put("reason", node.path("reason").asText("normal"));
                    out.put("sampling_ok", node.has("sampling_ok") ? node.path("sampling_ok").asBoolean(true) : null);
                    out.put("cpu_ready", node.has("cpu_ready") ? node.path("cpu_ready").asBoolean(false) : null);
                    out.put("cpu_percent_single_core", node.has("cpu_percent_single_core") ? node.path("cpu_percent_single_core").asDouble() : null);
                    out.put("rss_bytes", node.has("rss_bytes") ? node.path("rss_bytes").asLong() : null);
                    out.put("scan_active", node.has("scan_active") ? node.path("scan_active").asBoolean(false) : false);
                    if (node.has("manual_paused")) {
                        out.put("manual_paused", node.path("manual_paused").asBoolean(false));
                        hasExplicitPause = true;
                    }
                    if (node.has("at") && !node.path("at").asText("").isBlank()) {
                        out.put("reported_at", node.path("at").asText());
                    }
                    if (node.has("queue_stats") && node.get("queue_stats").isObject()) {
                        var qs = node.get("queue_stats");
                        Map<String, Object> qm = new HashMap<>();
                        qm.put("bytes", qs.path("bytes").asLong(0L));
                        qm.put("limit_bytes", qs.path("limitBytes").asLong(0L));
                        qm.put("bulk_evicted", qs.path("bulkEvicted").asLong(0L));
                        qm.put("standard_evicted", qs.path("standardEvicted").asLong(0L));
                        qm.put("critical_evicted", qs.path("criticalEvicted").asLong(0L));
                        qm.put("capacity_rejected", qs.path("capacityRejected").asLong(0L));
                        out.put("queue_stats", qm);
                    }
                    if (node.has("workdir_usage") && node.get("workdir_usage").isObject()) {
                        var wu = node.get("workdir_usage");
                        Map<String, Object> wm = new HashMap<>();
                        wm.put("total_bytes", wu.path("totalBytes").asLong(0L));
                        wm.put("hard_limit_bytes", wu.path("hardLimitBytes").asLong(0L));
                        wm.put("free_disk_bytes", wu.path("freeDiskBytes").asLong(0L));
                        wm.put("budget_rejects", wu.path("budgetRejects").asLong(0L));
                        out.put("workdir_usage", wm);
                    }
                    if (node.has("quarantine_reconcile") && node.get("quarantine_reconcile").isObject()) {
                        var qr = node.get("quarantine_reconcile");
                        Map<String, Object> qrm = new HashMap<>();
                        qrm.put("scanned_objects", qr.path("scanned_objects").asInt(0));
                        qrm.put("active_objects", qr.path("active_objects").asInt(0));
                        qrm.put("promoted_active", qr.path("promoted_active").asInt(0));
                        qrm.put("rolled_back_prepared", qr.path("rolled_back_prepared").asInt(0));
                        qrm.put("review_required", qr.path("review_required").asInt(0));
                        qrm.put("corrupt_meta", qr.path("corrupt_meta").asInt(0));
                        out.put("quarantine_reconcile", qrm);
                    }
                }
            } catch (RuntimeException ignored) {
                // Keep raw observed_at even if detail JSON is malformed.
            }
        }
        if (!hasExplicitPause && commandPaused != null) {
            out.put("manual_paused", commandPaused);
        }
        return out;
    }

    private Boolean latestManualPauseCommand(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT CAST(payload AS TEXT) AS payload_json
                FROM t_command
                WHERE agent_id = ? AND type = 'agent_control' AND status = 4
                ORDER BY id DESC LIMIT 10
                """, agentId);
        for (Map<String, Object> row : rows) {
            Object rawPayload = row.get("payload_json");
            if (rawPayload == null) {
                continue;
            }
            try {
                var p = com.alinksec.common.util.JsonUtils.read(String.valueOf(rawPayload));
                String encoded = p == null ? "" : p.path("command_b64").asText("");
                if (!encoded.isBlank()) {
                    var cmd = com.alinksec.proto.Command.parseFrom(java.util.Base64.getDecoder().decode(encoded));
                    if (cmd.hasAgentControl()) {
                        var act = cmd.getAgentControl().getAction();
                        if (act == com.alinksec.proto.CmdAgentControl.Action.PAUSE_COLLECT) {
                            return Boolean.TRUE;
                        }
                        if (act == com.alinksec.proto.CmdAgentControl.Action.RESUME_COLLECT) {
                            return Boolean.FALSE;
                        }
                    }
                }
            } catch (Exception ignored) {
                // Ignore malformed historical payloads.
            }
        }
        return null;
    }

    private Map<String, Object> latestConfigIntegrity(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT CAST(detail AS TEXT) AS detail_json, last_time, action_taken
                FROM t_alert
                WHERE agent_id = ? AND event_type = 'self_defense' AND rule_id = 'agent-config-integrity'
                ORDER BY last_time DESC, id DESC LIMIT 1
                """, agentId);
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> out = new HashMap<>();
        out.put("observed_at", rows.get(0).get("last_time"));
        out.put("action_taken", rows.get(0).get("action_taken"));
        Object raw = rows.get(0).get("detail_json");
        if (raw != null) {
            try {
                var node = com.alinksec.common.util.JsonUtils.read(String.valueOf(raw));
                if (node != null && node.isObject()) {
                    out.put("file", node.path("file").asText(""));
                    out.put("path", node.path("path").asText(""));
                    out.put("reason", node.path("reason").asText(""));
                    out.put("action", node.path("action").asText(""));
                    out.put("shadow", node.path("shadow").asText(""));
                    if (node.has("time")) {
                        out.put("event_time", node.path("time").asLong(0L));
                    }
                }
            } catch (RuntimeException ignored) {
                // Keep observed_at even if detail JSON is malformed.
            }
        }
        return out;
    }

    private List<Map<String, Object>> recentProtectActions(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT c.cmd_id, c.status, c.retry_count, c.created_at, c.sent_at, c.finished_at,
                       u.username AS operator, CAST(c.payload AS TEXT) AS payload_json, CAST(c.result AS TEXT) AS result_json
                FROM t_command c
                LEFT JOIN t_user u ON u.id = c.issued_by
                WHERE c.agent_id = ? AND c.type = 'protect_action'
                ORDER BY c.id DESC LIMIT 10
                """, agentId);
        for (Map<String, Object> row : rows) {
            Object rawPayload = row.remove("payload_json");
            Object rawResult = row.remove("result_json");
            try {
                var p = rawPayload == null ? null : com.alinksec.common.util.JsonUtils.read(String.valueOf(rawPayload));
                String actionName = "";
                String targetVal = "";
                String reasonVal = "";
                long ct = 0L;
                long durationSec = 0L;
                String encoded = p == null ? "" : p.path("command_b64").asText("");
                if (!encoded.isBlank()) {
                    var cmd = com.alinksec.proto.Command.parseFrom(java.util.Base64.getDecoder().decode(encoded));
                    if (cmd.hasProtectAction()) {
                        var pa = cmd.getProtectAction();
                        actionName = pa.getAction().name();
                        targetVal = pa.getTarget();
                        reasonVal = pa.getReason();
                        ct = pa.getProcessCreateTimeMs();
                        durationSec = pa.getDurationSec();
                    }
                }
                if (actionName.isEmpty() && p != null) {
                    var pa = p.has("protectAction") ? p.path("protectAction") : p.path("protect_action");
                    actionName = pa.path("action").asText("");
                    targetVal = pa.path("target").asText("");
                    reasonVal = pa.path("reason").asText("");
                    ct = pa.has("processCreateTimeMs") ? pa.path("processCreateTimeMs").asLong(0L) : pa.path("process_create_time_ms").asLong(0L);
                    durationSec = pa.has("durationSec") ? pa.path("durationSec").asLong(0L) : pa.path("duration_sec").asLong(0L);
                }
                row.put("action", actionName);
                row.put("target", targetVal);
                row.put("reason", reasonVal);
                row.put("process_create_time_ms", ct);
                row.put("duration_sec", durationSec);
            } catch (Exception ignored) {
                row.put("action", "");
                row.put("target", "");
                row.put("reason", "");
                row.put("process_create_time_ms", 0L);
            }
            try {
                var r = rawResult == null ? null : com.alinksec.common.util.JsonUtils.read(String.valueOf(rawResult));
                row.put("result_message", r == null ? "" : r.path("message").asText(r.path("reason").asText("")));
                if (r != null && r.has("late_ack") && r.get("late_ack").isObject()) {
                    row.put("late_ack", com.alinksec.common.util.JsonUtils.read(r.get("late_ack").toString(), Map.class));
                }
            } catch (RuntimeException ignored) {
                row.put("result_message", "");
            }
        }
        return rows;
    }

    public List<Map<String, Object>> groups() {
        return jdbc.queryForList("""
                SELECT g.id, g.name, count(a.id) AS host_count
                FROM t_host_group g
                LEFT JOIN t_agent a ON a.group_id = g.id AND a.status <> 4
                GROUP BY g.id, g.name ORDER BY g.id
                """);
    }

    public List<Map<String, Object>> software(String agentId, String keyword, int page, int size) {
        int safePage = Math.max(1, page);
        int safeSize = Math.max(1, Math.min(size, 500));
        String normalizedKeyword = blankToNull(keyword);
        return jdbc.queryForList("""
                SELECT name, version, vendor, install_time, source, architecture
                FROM t_asset_software WHERE agent_id = ?
                  AND (CAST(? AS TEXT) IS NULL OR LOWER(name) LIKE LOWER('%' || ? || '%'))
                ORDER BY name, source, architecture, version LIMIT ? OFFSET ?
                """, agentId, normalizedKeyword, normalizedKeyword, safeSize, com.alinksec.common.web.PageBounds.offset(safePage, safeSize));
    }

    public long softwareCount(String agentId, String keyword) {
        String normalizedKeyword = blankToNull(keyword);
        Long total = jdbc.queryForObject("""
                SELECT count(*)
                FROM t_asset_software WHERE agent_id = ?
                  AND (CAST(? AS TEXT) IS NULL OR LOWER(name) LIKE LOWER('%' || ? || '%'))
                """, Long.class, agentId, normalizedKeyword, normalizedKeyword);
        return total == null ? 0L : total;
    }

    public List<Map<String, Object>> ports(String agentId) {
        return jdbc.queryForList("""
                SELECT port, protocol, process, bind_addr
                FROM t_asset_port WHERE agent_id = ?
                ORDER BY port
                """, agentId);
    }

    public List<Map<String, Object>> accounts(String agentId) {
        return jdbc.queryForList("""
                SELECT name, uid, gid, shell, login_enabled, last_login, risky, risky_reason
                FROM t_asset_account WHERE agent_id = ?
                ORDER BY uid
                """, agentId);
    }

    public List<Map<String, Object>> disks(String agentId) {
        return jdbc.queryForList("SELECT mount,fs_type,total_bytes,used_bytes FROM t_asset_disk WHERE agent_id=? ORDER BY mount",agentId);
    }

    public List<Map<String, Object>> processes(String agentId) {
        return jdbc.queryForList("SELECT pid, name, exe, cmdline, username, rss_bytes, create_time_ms, updated_at FROM t_asset_process WHERE agent_id = ? ORDER BY rss_bytes DESC, pid LIMIT 500", agentId);
    }

    public List<Map<String, Object>> containers(String agentId) {
        return jdbc.queryForList("""
                SELECT container_id, name, image, image_id, orchestrator, namespace, status, created_at, started_at, ports, labels, risky, risk_reasons, updated_at
                FROM t_asset_container WHERE agent_id = ? ORDER BY name
                """, agentId);
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
