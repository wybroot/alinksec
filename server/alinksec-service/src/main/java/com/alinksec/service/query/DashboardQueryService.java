package com.alinksec.service.query;

import com.alinksec.service.config.DatabaseDialect;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;

/**
 * 安全总览查询（Dashboard / 大屏共用，数据全部来自真实落库表）。
 */
@Service
public class DashboardQueryService {

    private final JdbcTemplate jdbc;
    private final DatabaseDialect database;

    public DashboardQueryService(JdbcTemplate jdbc, DatabaseDialect database) {
        this.jdbc = jdbc;
        this.database = database;
    }

    public Map<String, Object> summary() {
        Map<String, Object> result = new HashMap<>();

        // 主机状态（0待激活 1在线 2离线）
        List<Map<String, Object>> hostRows = jdbc.queryForList("""
                SELECT status, count(*) AS cnt FROM t_agent
                WHERE deleted=FALSE AND status <> 4 GROUP BY status
                """);
        long total = 0, online = 0, offline = 0;
        for (var row : hostRows) {
            long cnt = ((Number) row.get("cnt")).longValue();
            total += cnt;
            switch (((Number) row.get("status")).intValue()) {
                case 1 -> online += cnt;
                case 2, 3 -> offline += cnt;
            }
        }
        Map<String, Object> hosts = new HashMap<>();
        hosts.put("total", total);
        hosts.put("online", online);
        hosts.put("offline", offline);
        hosts.put("weekNew", jdbc.queryForObject(
                "SELECT count(*) FROM t_agent WHERE status <> 4 AND created_at >= ?",
                Long.class, database.startOfDayDaysAgo(7)));
        hosts.put("protectOn", jdbc.queryForObject(
                "SELECT count(*) FROM t_agent WHERE status <> 4 AND protect_enabled", Long.class));
        result.put("hosts", hosts);
        result.put("samples", jdbc.queryForList("""
                SELECT CAST(s.sampled_at / 60000 AS BIGINT) * 60000 AS sampled_at,
                       AVG(s.cpu_percent) AS cpu_percent, AVG(s.mem_percent) AS mem_percent
                FROM t_host_sample s JOIN t_agent a ON a.agent_id=s.agent_id
                WHERE a.deleted=FALSE AND a.status<>4 AND s.sampled_at>=?
                GROUP BY CAST(s.sampled_at / 60000 AS BIGINT) ORDER BY 1
                """, System.currentTimeMillis() - 3600000L));

        // 告警
        Map<String, Object> alerts = new HashMap<>();
        long through=System.currentTimeMillis(),from=through-java.time.Duration.ofDays(30).toMillis();
        alerts.put("automated30d",jdbc.queryForObject("SELECT count(*) FROM t_automatic_response WHERE received_at>=? AND received_at<=?",Long.class,from,through));
        alerts.put("automated30dFrom",from);alerts.put("automated30dThrough",through);
        alerts.put("open", jdbc.queryForObject(
                "SELECT count(*) FROM t_alert WHERE status IN (0,1)", Long.class));
        alerts.put("criticalOpen", jdbc.queryForObject(
                "SELECT count(*) FROM v_alert_severity WHERE status IN (0,1) AND severity_level >= 4", Long.class));
        alerts.put("legacyUnclassifiedOpen", jdbc.queryForObject(
                "SELECT count(*) FROM v_alert_severity WHERE status IN (0,1) AND severity_source='legacy_unclassified'", Long.class));
        alerts.put("today", jdbc.queryForObject(
                "SELECT count(*) FROM t_alert WHERE first_time >= ?", Long.class, database.startOfToday()));
        alerts.put("bySeverity", jdbc.queryForList("""
                SELECT severity_level AS severity, count(*) AS count
                FROM v_alert_severity WHERE status IN (0,1) GROUP BY severity_level ORDER BY severity_level
                """));
        result.put("alerts", alerts);

        // 病毒 / 漏洞
        Map<String, Object> virus = new HashMap<>();
        virus.put("findings30d", jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding WHERE created_at >= ?", Long.class,
                database.startOfDayDaysAgo(30)));
        virus.put("quarantined", jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding WHERE status IN (1,2)", Long.class));
        virus.put("todo", jdbc.queryForObject(
                "SELECT count(*) FROM t_virus_finding WHERE status = 0", Long.class));
        result.put("virus", virus);

        Map<String, Object> vuln = new HashMap<>();
        vuln.put("open", jdbc.queryForObject(
                "SELECT count(*) FROM t_vuln_finding WHERE status IN (0,1)", Long.class));
        vuln.put("highOpen", jdbc.queryForObject(
                "SELECT count(*) FROM t_vuln_finding WHERE status IN (0,1) AND severity >= 3", Long.class));
        result.put("vuln", vuln);

        // 基线最近一次任务
        Map<String, Object> baseline = new HashMap<>();
        List<Map<String, Object>> blRows = jdbc.queryForList("""
                SELECT ROUND(AVG(score), 2) AS avg_score, count(*) AS agents
                FROM t_baseline_summary
                WHERE (task_id, checked_at) IN (
                    SELECT task_id, max(checked_at) FROM t_baseline_summary GROUP BY task_id
                ) AND task_id = (SELECT max(id) FROM t_baseline_task)
                """);
        if (!blRows.isEmpty() && blRows.get(0).get("avg_score") != null) {
            baseline.put("avgScore", ((Number) blRows.get(0).get("avg_score")).doubleValue());
            baseline.put("hostsChecked", ((Number) blRows.get(0).get("agents")).longValue());
        }
        result.put("baseline", baseline);

        return result;
    }

    /** 近 N 天每日新增告警（趋势图） */
    public List<Map<String, Object>> alertTrend(int days) {
        String bucket = database.dayBucket("first_time");
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT %s AS day, count(*) AS count,
                       SUM(CASE WHEN status = 2 THEN 1 ELSE 0 END) AS handled
                FROM t_alert WHERE first_time >= ?
                GROUP BY %s ORDER BY day
                """.formatted(bucket, bucket), database.startOfDayDaysAgo(days - 1));
        return fillTrend(days, rows, "count", "handled");
    }

    /** 告警事件类型分布 */
    public List<Map<String, Object>> eventTypeDistribution() {
        return jdbc.queryForList("""
                SELECT event_type AS type, count(*) AS count
                FROM t_alert WHERE status IN (0,1)
                GROUP BY event_type ORDER BY count DESC
                """);
    }

    /** Platform calendar days: virus alerts and deduplicated, confirmed automatic responses. */
    public List<Map<String, Object>> screenTrend(int days) {
        String bucket = database.dayBucket("first_time");
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT %s AS day, count(*) AS virus
                FROM t_alert WHERE event_type='virus' AND first_time >= ?
                GROUP BY %s ORDER BY day
                """.formatted(bucket, bucket), database.startOfDayDaysAgo(days - 1));
        var byDay=new LinkedHashMap<String,Map<String,Object>>();
        for(var row:rows)byDay.put(String.valueOf(row.get("day")),new HashMap<>(row));
        String responseBucket=database.dayBucketMillis("received_at");
        long start=LocalDate.now(ZoneId.of("Asia/Shanghai")).minusDays(days-1)
                .atStartOfDay(ZoneId.of("Asia/Shanghai")).toInstant().toEpochMilli();
        var responses=jdbc.queryForList("SELECT "+responseBucket+" AS day,count(*) AS blocked FROM t_automatic_response WHERE received_at>=? AND received_at<=? GROUP BY "+responseBucket,start,System.currentTimeMillis());
        for(var row:responses)byDay.computeIfAbsent(String.valueOf(row.get("day")),key->new HashMap<>(Map.of("day",key))).put("blocked",row.get("blocked"));
        return fillTrend(days, new java.util.ArrayList<>(byDay.values()), "virus", "blocked");
    }

    /** 大屏雷达：最近一次基线任务的等保维度通过率（category -> 0~100） */
    public List<Map<String, Object>> baselineCategories() {
        return jdbc.queryForList("""
                SELECT i.category,
                       round(100.0 * sum(CASE WHEN r.passed THEN 1 ELSE 0 END) / count(*)) AS pass_rate
                FROM t_baseline_result r
                JOIN v_baseline_result_definition i ON i.result_id = r.id
                WHERE r.task_id = (SELECT max(id) FROM t_baseline_task WHERE status IN (2, 3))
                GROUP BY i.category
                ORDER BY i.category
                """);
    }

    /** 告警最多的主机 TOP N */
    public List<Map<String, Object>> topRiskHosts(int limit) {
        return jdbc.queryForList("""
                SELECT a.agent_id, a.hostname, count(*) AS alert_count
                FROM t_alert t JOIN t_agent a ON a.agent_id = t.agent_id
                WHERE t.status IN (0,1)
                GROUP BY a.agent_id, a.hostname
                ORDER BY alert_count DESC LIMIT ?
                """, limit);
    }

    private List<Map<String, Object>> fillTrend(int days, List<Map<String, Object>> rows,
                                                String firstMetric, String secondMetric) {
        Map<String, Map<String, Object>> byDay = new HashMap<>();
        for (Map<String, Object> row : rows) {
            byDay.put(String.valueOf(row.get("day")), row);
        }
        LocalDate today = LocalDate.now(ZoneId.of("Asia/Shanghai"));
        List<Map<String, Object>> result = new java.util.ArrayList<>(days);
        for (int offset = days - 1; offset >= 0; offset--) {
            LocalDate day = today.minusDays(offset);
            Map<String, Object> source = byDay.get(day.toString());
            Map<String, Object> point = new LinkedHashMap<>();
            point.put("date", day.format(java.time.format.DateTimeFormatter.ofPattern("MM-dd")));
            point.put(firstMetric, source == null ? 0L : number(source.get(firstMetric)));
            point.put(secondMetric, source == null ? 0L : number(source.get(secondMetric)));
            result.add(point);
        }
        return result;
    }

    private static long number(Object value) {
        return value instanceof Number number ? number.longValue() : 0L;
    }
}
