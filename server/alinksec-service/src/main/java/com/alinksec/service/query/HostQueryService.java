package com.alinksec.service.query;

import org.springframework.jdbc.core.JdbcTemplate;
import com.alinksec.common.util.JsonUtils;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
        StringBuilder where = new StringBuilder(" WHERE a.deleted = FALSE AND a.status <> 4");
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
        if (Long.valueOf(0).equals(groupId)) {
            where.append(" AND a.group_id IS NULL");
        } else if (groupId != null) {
            where.append(" AND a.group_id = ?");
            args.add(groupId);
        }
        String cond = where.toString();
        var counts = jdbc.queryForMap("""
                SELECT count(*) AS total, count(CASE WHEN a.status=1 THEN 1 END) AS online,
                       count(CASE WHEN a.status IN (2,3) THEN 1 END) AS offline,
                       count(CASE WHEN a.status=0 THEN 1 END) AS pending,
                       count(CASE WHEN a.group_id IS NULL THEN 1 END) AS ungrouped
                FROM t_agent a
                """ + cond, args.toArray());

        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(size);
        pageArgs.add(com.alinksec.common.web.PageBounds.offset(page,size));
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT a.agent_id, a.hostname, a.ip, a.os_type, a.os_version, a.kernel, a.arch,
                       a.group_id, g.name AS group_name,
                       hs.sampled_at, hs.cpu_percent, hs.mem_percent, hs.uptime_sec, hs.process_count AS live_process_count,
                       (SELECT count(*) FROM t_asset_collection_state cs WHERE cs.agent_id=a.agent_id
                         AND cs.status='complete') AS completed_collections,
                       a.agent_version, a.policy_version, a.maintenance_until, a.status, a.protect_enabled, a.last_heartbeat,
                       a.virus_execution_contract, a.virus_db_version, a.process_action_contract,
                       a.identity_contract, a.cert_serial, a.upgrade_contract,
                       EXISTS(SELECT 1 FROM t_command u WHERE u.agent_id=a.agent_id
                           AND u.type='agent_upgrade' AND u.status BETWEEN 0 AND 3) AS upgrade_pending,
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
                LEFT JOIN t_host_sample hs ON hs.agent_id=a.agent_id AND hs.slot=(
                    SELECT x.slot FROM t_host_sample x WHERE x.agent_id=a.agent_id ORDER BY x.sampled_at DESC LIMIT 1)
                """ + cond + "\n" + """
                ORDER BY a.status, a.hostname, a.agent_id
                LIMIT ? OFFSET ?
                """, pageArgs.toArray());

        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", counts.get("total"));
        result.put("summary", counts);
        return result;
    }

    public Map<String, Object> detail(String agentId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT t_agent.agent_id, t_agent.hostname, t_agent.ip, t_agent.os_type, t_agent.os_version, t_agent.kernel, t_agent.arch, t_agent.agent_version,
                       t_agent.group_id, g.name AS group_name,
                       t_agent.machine_id, t_agent.status, t_agent.maintenance_until, t_agent.protect_enabled, t_agent.policy_version, t_agent.last_heartbeat, t_agent.created_at,
                       t_agent.identity_contract, t_agent.cert_serial, t_agent.pending_cert_serial, t_agent.cert_expires_at, t_agent.cert_rotated_at, t_agent.revoked_at, t_agent.revoke_reason,
                       t_agent.isolation_status, t_agent.isolation_command_id, t_agent.isolation_error, t_agent.isolation_updated_at, t_agent.isolation_contract, t_agent.isolation_automatic, t_agent.isolation_lease_deadline,
                       t_agent.distro_id, t_agent.distro_version, t_agent.software_inventory_source, t_agent.software_identity_error, t_agent.package_repair_contract, t_agent.virus_execution_contract, t_agent.virus_db_version,
                       t_agent.process_action_contract, t_agent.hardware_json, t_agent.resources_json,
                       t_agent.software_collection_status, t_agent.software_collection_error, t_agent.software_attempted_at, t_agent.software_succeeded_at,
                       (SELECT count(*) FROM t_asset_software s WHERE s.agent_id = t_agent.agent_id) AS software_count,
                       (SELECT count(*) FROM t_asset_process p WHERE p.agent_id = t_agent.agent_id) AS process_count
                FROM t_agent
                LEFT JOIN t_host_group g ON g.id = t_agent.group_id
                WHERE t_agent.agent_id = ? AND t_agent.status <> 4
                """, agentId);
        if (rows.isEmpty()) {
            return null;
        }
        var result=rows.get(0);
        for (String field : List.of("hardware", "resources")) {
            Object json = result.remove(field + "_json");
            if (json instanceof String value) result.put(field, JsonUtils.read(value));
        }
        result.put("samples", jdbc.queryForList("""
                SELECT sampled_at, cpu_percent, mem_percent FROM t_host_sample
                WHERE agent_id=? AND sampled_at>=? ORDER BY sampled_at
                """, agentId, System.currentTimeMillis() - 3600000));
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
                SELECT g.id, g.name, g.description, count(a.id) AS host_count
                FROM t_host_group g
                LEFT JOIN t_agent a ON a.group_id = g.id AND a.deleted = FALSE AND a.status <> 4
                GROUP BY g.id, g.name, g.description ORDER BY g.id
                """);
    }

    @Transactional
    public Map<String, Object> createGroup(String rawName, String rawDescription) {
        String name = rawName == null ? "" : rawName.trim();
        if (name.isEmpty() || name.length() > 64 || name.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("主机组名称不能为空、不能超过 64 个字符且不能包含控制字符");
        }
        String description = rawDescription == null ? "" : rawDescription.trim();
        if (description.length() > 256 || description.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("主机组说明不能超过 256 个字符且不能包含控制字符");
        }
        Integer exists = jdbc.queryForObject("SELECT count(*) FROM t_host_group WHERE name = ?", Integer.class, name);
        if (exists != null && exists > 0) {
            throw new IllegalArgumentException("主机组名称已存在");
        }
        jdbc.update("INSERT INTO t_host_group (name, description) VALUES (?, ?)", name, description);
        Map<String, Object> created = jdbc.queryForMap(
                "SELECT id, name, description FROM t_host_group WHERE name = ?", name);
        Map<String, Object> out = new HashMap<>(created);
        out.put("host_count", 0L);
        return out;
    }

    @Transactional
    public Map<String, Object> deleteGroup(long groupId) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id, name FROM t_host_group WHERE id = ?", groupId);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("主机组不存在");
        }
        Integer scheduleRefs = jdbc.queryForObject(
                "SELECT count(*) FROM t_report_schedule WHERE group_id = ?", Integer.class, groupId);
        if (scheduleRefs != null && scheduleRefs > 0) {
            throw new IllegalArgumentException("该主机组正被定时报表任务引用，请先调整报表范围后再删除");
        }
        // Only detach inactive codes. The foreign key also protects a concurrent new binding.
        jdbc.update("""
                UPDATE t_enroll_token SET group_id = NULL WHERE group_id = ?
                  AND (status <> 1 OR expire_at <= CURRENT_TIMESTAMP OR used_count >= max_uses)
                """, groupId);
        if (!jdbc.queryForList("SELECT id FROM t_enroll_token WHERE group_id = ? LIMIT 1", groupId).isEmpty()) {
            throw new IllegalArgumentException("该主机组仍绑定可用注册码，请联系管理员吊销或等待失效后再删除");
        }
        int unassigned = jdbc.update("UPDATE t_agent SET group_id = NULL WHERE group_id = ?", groupId);
        jdbc.update("DELETE FROM t_host_group WHERE id = ?", groupId);
        Map<String, Object> out = new HashMap<>();
        out.put("deleted", true);
        out.put("id", groupId);
        out.put("name", rows.get(0).get("name"));
        out.put("unassigned_hosts", unassigned);
        return out;
    }

    public record Member(String agentId, Long groupId) {}

    @Transactional
    public int moveMembers(Long target, List<Member> members) {
        if (members.isEmpty() || members.size() > 100) {
            throw new IllegalArgumentException("每次请选择 1 至 100 台主机");
        }
        if (target != null && jdbc.queryForList("SELECT id FROM t_host_group WHERE id=?", target).isEmpty()) {
            throw new IllegalArgumentException("目标主机组不存在，请刷新后重新选择");
        }
        if (members.stream().map(Member::agentId).distinct().count() != members.size()) {
            throw new IllegalArgumentException("不能重复选择同一台主机");
        }
        // Lock in a stable order. A stale selection must roll back the entire move.
        String update = "UPDATE t_agent SET group_id=? WHERE agent_id=? AND deleted=FALSE AND status<>4 AND ";
        for (Member member : members.stream().sorted(java.util.Comparator.comparing(Member::agentId)).toList()) {
            int rows = member.groupId() == null
                    ? jdbc.update(update + "group_id IS NULL", target, member.agentId())
                    : jdbc.update(update + "group_id=?", target, member.agentId(), member.groupId());
            if (rows != 1) {
                throw new IllegalArgumentException("主机状态或分组已变更，本次未移动任何主机，请重新选择");
            }
        }
        return members.size();
    }

    @Transactional
    public Map<String, Object> assignHostGroup(String agentId, Long groupId) {
        Integer agentExists = jdbc.queryForObject(
                "SELECT count(*) FROM t_agent WHERE agent_id = ? AND deleted = FALSE AND status <> 4",
                Integer.class, agentId);
        if (agentExists == null || agentExists != 1) {
            throw new IllegalArgumentException("主机不存在或已禁用");
        }
        String groupName = null;
        if (groupId != null) {
            List<Map<String, Object>> g = jdbc.queryForList("SELECT name FROM t_host_group WHERE id = ?", groupId);
            if (g.isEmpty()) {
                throw new IllegalArgumentException("主机组不存在");
            }
            groupName = String.valueOf(g.get(0).get("name"));
        }
        jdbc.update("UPDATE t_agent SET group_id = ? WHERE agent_id = ? AND deleted = FALSE AND status <> 4",
                groupId, agentId);
        Map<String, Object> out = new HashMap<>();
        out.put("agent_id", agentId);
        out.put("group_id", groupId);
        out.put("group_name", groupName);
        return out;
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
