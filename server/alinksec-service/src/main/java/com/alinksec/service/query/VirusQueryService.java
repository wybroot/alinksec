package com.alinksec.service.query;

import com.alinksec.service.config.DatabaseDialect;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 病毒查杀查询：任务 / 检出 / 特征库 / 白名单。
 */
@Service
public class VirusQueryService {

    private final JdbcTemplate jdbc;
    private final DatabaseDialect database;

    public VirusQueryService(JdbcTemplate jdbc, DatabaseDialect database) {
        this.jdbc = jdbc;
        this.database = database;
    }

    public Map<String, Object> tasks(int page, int size) {
        page=Math.max(1,page); size=Math.max(1,Math.min(size,100));
        Long total = jdbc.queryForObject("SELECT count(*) FROM t_virus_scan_task", Long.class);
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT t.id, t.task_no, t.name, t.mode, CAST(t.scope AS TEXT) AS scope, t.status, t.progress,
                       (SELECT count(*) FROM t_virus_finding f WHERE f.task_id = t.id) AS findings,
                       t.created_at, t.started_at, t.finished_at,t.expected_db_version,t.scan_engine,
                       (SELECT count(*) FROM t_virus_task_agent m WHERE m.task_id=t.id) AS total_hosts,
                       (SELECT count(*) FROM t_virus_task_agent m WHERE m.task_id=t.id AND m.state='pending') AS pending_hosts,
                       (SELECT count(*) FROM t_virus_task_agent m WHERE m.task_id=t.id AND m.state='complete') AS complete_hosts
                FROM t_virus_scan_task t ORDER BY t.id DESC LIMIT ? OFFSET ?
                """, size, com.alinksec.common.web.PageBounds.offset(page,size));
        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    public Map<String, Object> findings(Integer status, String agentId, int page, int size) {
        page=Math.max(1,page); size=Math.max(1,Math.min(size,100));
        StringBuilder where = new StringBuilder(" WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (status != null) {
            where.append(" AND f.status = ?");
            args.add(status);
        }
        if (agentId != null && !agentId.isBlank()) {
            where.append(" AND f.agent_id = ?");
            args.add(agentId.trim());
        }
        String cond = where.toString();

        Long total = jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding f" + cond, Long.class, args.toArray());
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(size);
        pageArgs.add(com.alinksec.common.web.PageBounds.offset(page,size));
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT f.id, f.task_id, f.agent_id, a.hostname, f.path, f.name, f.sha256, f.size,
                       f.engine, f.severity, f.action_taken, f.status, f.created_at,f.quarantine_id,f.action_error,
                       (SELECT count(*) FROM t_virus_action_evidence h WHERE h.finding_id=f.id AND h.state='pending') AS pending_actions,
                       (SELECT h.state FROM t_virus_action_evidence h WHERE h.finding_id=f.id ORDER BY h.created_at DESC,h.id DESC LIMIT 1) AS last_action_state,
                       (SELECT h.error FROM t_virus_action_evidence h WHERE h.finding_id=f.id ORDER BY h.created_at DESC,h.id DESC LIMIT 1) AS last_action_error,
                       (SELECT count(*) FROM t_virus_whitelist w WHERE w.type='hash' AND lower(w.value)=lower(f.sha256)) AS hash_whitelisted,
                       a.virus_execution_contract
                FROM t_virus_finding f LEFT JOIN t_agent a ON a.agent_id = f.agent_id""" + cond
                + " ORDER BY f.created_at DESC, f.id DESC LIMIT ? OFFSET ?", pageArgs.toArray());
        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    public List<Map<String, Object>> dbVersions() {
        return jdbc.queryForList("""
                SELECT id, db_version, sha256, size, hash_count, rule_count, imported_at
                FROM t_virus_db ORDER BY id DESC
                """);
    }

    public List<Map<String, Object>> whitelist() {
        return jdbc.queryForList("""
                SELECT id, type, value, remark, created_at
                FROM t_virus_whitelist ORDER BY id DESC
                """);
    }

    public Map<String, Object> stats() {
        Map<String, Object> result = new HashMap<>();
        result.put("findings30d", jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding WHERE created_at >= ?",
                Long.class, database.startOfDayDaysAgo(30)));
        result.put("quarantined", jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding WHERE status IN (1,2)", Long.class));
        result.put("todo",jdbc.queryForObject("SELECT count(*) FROM t_virus_finding WHERE status=0",Long.class));
        result.put("realtime",jdbc.queryForMap("SELECT realtime_enabled,realtime_action,revision FROM t_virus_state WHERE id=1"));
        var distribution = jdbc.queryForMap("""
                WITH latest AS (SELECT db_version, hash_count, rule_count, imported_at
                                FROM t_virus_db ORDER BY id DESC LIMIT 1)
                SELECT d.db_version, d.hash_count, d.rule_count, d.imported_at, totals.*
                FROM (SELECT count(*) AS total,
                             count(CASE WHEN a.status=1 THEN 1 END) AS online,
                             count(CASE WHEN a.status=1 AND v.db_version=a.virus_db_version
                                        AND v.hash_count+v.rule_count>0 THEN 1 END) AS synced,
                             count(CASE WHEN a.status=1 AND COALESCE(a.virus_db_version,'')='' THEN 1 END) AS missing
                      FROM t_agent a LEFT JOIN latest v ON TRUE
                      WHERE a.deleted=FALSE AND a.status<>4) totals LEFT JOIN latest d ON TRUE
                """);
        Map<String, Object> latest = new HashMap<>();
        for (String field : List.of("db_version", "hash_count", "rule_count", "imported_at")) {
            latest.put(field, distribution.remove(field));
        }
        result.put("distribution", distribution);
        result.put("latestDb", latest.get("db_version") == null ? List.of() : List.of(latest));
        return result;
    }

    /** Use one statement so counts, reported versions and the release refer to the same snapshot. */
    public Map<String, Object> signatureHosts(String state, String keyword, int page, int size) {
        String condition = switch (state) {
            case "attention" -> "sync_state IN ('missing','different','unavailable')";
            case "all" -> "1=1";
            case "missing", "different", "synced", "offline", "unavailable" -> "sync_state=?";
            default -> throw new IllegalArgumentException("未知的特征库同步状态");
        };
        if (keyword.length() > 128) throw new IllegalArgumentException("主机关键词最多 128 个字符");
        size = Math.max(1, Math.min(size, 100));
        String search = "%" + keyword.strip().replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
        List<Object> args = new ArrayList<>(List.of(search, search, search));
        if (condition.contains("?")) args.add(state);
        args.add(size);
        args.add(com.alinksec.common.web.PageBounds.offset(Math.max(1, page), size));
        var rows = jdbc.queryForList("""
                WITH latest AS (SELECT db_version, hash_count + rule_count AS features
                                FROM t_virus_db ORDER BY id DESC LIMIT 1),
                hosts AS (
                    SELECT a.agent_id, a.hostname, a.ip, a.last_heartbeat, a.virus_db_version,
                           CASE WHEN a.status<>1 THEN 'offline'
                                WHEN COALESCE(d.features,0)=0 THEN 'unavailable'
                                WHEN COALESCE(a.virus_db_version,'')='' THEN 'missing'
                                WHEN a.virus_db_version=d.db_version THEN 'synced'
                                ELSE 'different' END AS sync_state
                    FROM t_agent a LEFT JOIN latest d ON TRUE
                    WHERE a.deleted=FALSE AND a.status<>4
                      AND (lower(a.hostname) LIKE lower(?) ESCAPE '!' OR lower(a.ip) LIKE lower(?) ESCAPE '!'
                           OR lower(a.agent_id) LIKE lower(?) ESCAPE '!')
                ),
                filtered AS (SELECT * FROM hosts WHERE %s),
                paged AS (SELECT * FROM filtered ORDER BY agent_id LIMIT ? OFFSET ?)
                SELECT summary.total, d.db_version AS target_version, d.features, p.*,
                       c.status AS update_status, c.created_at AS update_created_at, c.finished_at AS update_finished_at,
                       CASE WHEN %s THEN 0
                            WHEN c.status=5 AND CAST(%s AS TEXT)='2' AND %s='特征库更新进行中'
                            THEN 1 ELSE 0 END AS update_busy
                FROM (SELECT count(*) AS total FROM filtered) summary
                LEFT JOIN latest d ON TRUE LEFT JOIN paged p ON TRUE
                LEFT JOIN t_command c ON c.id=(SELECT max(u.id) FROM t_command u
                                               WHERE u.agent_id=p.agent_id AND u.type='signature_update')
                ORDER BY p.agent_id
                """.formatted(condition, database.isSqlite() ? "NOT json_valid(c.result)" : "FALSE",
                        database.jsonTextValue("c.result", "code"),
                        database.jsonTextValue("c.result", "message")), args.toArray());
        var first = rows.get(0);
        Map<String, Object> result = new HashMap<>();
        result.put("total", first.get("total"));
        result.put("version", first.get("target_version"));
        result.put("usable", first.get("features") instanceof Number n && n.longValue() > 0);
        for (var row : rows) {
            row.remove("total");
            row.remove("target_version");
            row.remove("features");
        }
        result.put("list", rows.stream().filter(row -> row.get("agent_id") != null).toList());
        return result;
    }

    public List<Map<String,Object>> taskEvidence(long task) {
        var rows=jdbc.queryForList("SELECT agent_id,state,evidence,evidence_sha256,received_at,late,expected_engine_version FROM t_virus_task_agent WHERE task_id=? ORDER BY agent_id",task);
        for(var row:rows) {
            String raw=String.valueOf(row.get("evidence"));
            if(!raw.isBlank()) { var json=com.alinksec.common.util.JsonUtils.read(raw); if(json.isObject()) ((com.fasterxml.jackson.databind.node.ObjectNode)json).remove("report_b64"); row.put("evidence",json); }
        }
        return rows;
    }
    public List<Map<String,Object>> actionHistory(long finding) {
        var history=new java.util.ArrayList<>(jdbc.queryForList("SELECT h.id,h.action,h.state,h.error,h.actor,u.username,h.command_id,h.created_at,h.finished_at,h.request_evidence,h.receipt FROM t_virus_action_evidence h LEFT JOIN t_user u ON u.id=h.actor WHERE h.finding_id=? ORDER BY h.created_at DESC,h.id DESC LIMIT 100",finding));
        for(var entry:history) for(String field:List.of("request_evidence","receipt")) {
            String raw=(String)entry.get(field); if(!raw.isBlank()) entry.put(field,com.alinksec.common.util.JsonUtils.read(raw));
        }
        for(var row:jdbc.queryForList("SELECT initial_evidence,created_at FROM t_virus_finding WHERE id=? AND initial_evidence<>''",finding)) {
            var initial=com.alinksec.common.util.JsonUtils.read((String)row.get("initial_evidence"));
            history.add(Map.of("action",initial.path("action").asText(),"state","observed","error",initial.path("action_error").asText(),"username","Agent 首次检出","command_id",initial.path("quarantine_id").asText(),"created_at",row.get("created_at"),"evidence",initial));
        }
        return history;
    }
}
