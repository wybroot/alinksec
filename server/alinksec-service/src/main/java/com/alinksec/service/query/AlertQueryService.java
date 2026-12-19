package com.alinksec.service.query;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 告警中心查询与处置。
 */
@Service
public class AlertQueryService {

    private final JdbcTemplate jdbc;

    public AlertQueryService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Map<String, Object> list(Integer status, Integer severity, String agentId,
                                    String eventType, int page, int size) {
        return list(status, severity, agentId, eventType, page, size, null, null);
    }

    public Map<String, Object> list(Integer status, Integer severity, String agentId,
                                    String eventType, int page, int size, Integer maxSeverity) {
        return list(status, severity, agentId, eventType, page, size, maxSeverity, null);
    }

    public Map<String, Object> list(Integer status, Integer severity, String agentId,
                                    String eventType, int page, int size, Integer maxSeverity, String keyword) {
        long offset = com.alinksec.common.web.PageBounds.offset(page, size);
        StringBuilder where = new StringBuilder(" WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (status != null && status == -1) {
            where.append(" AND t.status IN (0,1)");
        } else if (status != null) {
            where.append(" AND t.status = ?");
            args.add(status);
        } else {
            where.append(" AND t.status <> 9"); // 默认排除已删除（如有）
        }
        if (severity != null) {
            where.append(" AND t.severity_level >= ?");
            args.add(severity);
        }
        if (maxSeverity != null) {
            where.append(" AND t.severity_level <= ?");
            args.add(maxSeverity);
        }
        if (agentId != null && !agentId.isBlank()) {
            where.append(" AND t.agent_id = ?");
            args.add(agentId.trim());
        }
        if (eventType != null && !eventType.isBlank()) {
            where.append(" AND t.event_type = ?");
            args.add(eventType.trim());
        }
        if (keyword != null && !keyword.isBlank()) {
            where.append(" AND (LOWER(t.title) LIKE LOWER(?) OR LOWER(COALESCE(a.hostname, '')) LIKE LOWER(?) OR LOWER(t.agent_id) LIKE LOWER(?) OR LOWER(t.alert_no) LIKE LOWER(?))");
            String pattern = "%" + keyword.trim() + "%";
            args.add(pattern);
            args.add(pattern);
            args.add(pattern);
            args.add(pattern);
        }
        String cond = where.toString();

        Long total = jdbc.queryForObject(
                "SELECT count(*) FROM v_alert_severity t LEFT JOIN t_agent a ON a.agent_id = t.agent_id" + cond,
                Long.class, args.toArray());
        List<Object> pageArgs = new ArrayList<>(args);
        pageArgs.add(size);
        pageArgs.add(offset);
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT t.id, t.alert_no, t.agent_id, a.hostname, t.event_type, t.severity, t.severity_source, t.severity_level, t.title,
                       CAST(t.detail AS TEXT) AS detail, t.action_taken, t.status, t.count,
                       t.first_time, t.last_time, t.handle_remark, t.handled_at
                FROM v_alert_severity t LEFT JOIN t_agent a ON a.agent_id = t.agent_id""" + cond
                + " ORDER BY t.last_time DESC, t.id DESC LIMIT ? OFFSET ?", pageArgs.toArray());

        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    public List<Map<String, Object>> severityDistribution() {
        return jdbc.queryForList("""
                SELECT severity_level AS severity, count(*) AS count,
                       SUM(CASE WHEN severity_source='legacy_unclassified' THEN 1 ELSE 0 END) AS legacy_count
                FROM v_alert_severity WHERE status IN (0,1)
                GROUP BY severity_level ORDER BY severity_level
                """);
    }

    /** 处置告警：status 2=已处理 */
    public boolean handle(long id, long userId, String remark) {
        return jdbc.update("""
                UPDATE t_alert
                SET status = 2, handle_remark = ?, handled_by = ?, handled_at = CURRENT_TIMESTAMP
                WHERE id = ? AND status IN (0,1)
                """, remark, userId, id) > 0;
    }
}
