package com.alinksec.service.query;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 配置修复查询：任务列表 / 明细。
 */
@Service
public class FixQueryService {

    private final JdbcTemplate jdbc;

    public FixQueryService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Map<String, Object> tasks(int page, int size) {
        return tasks(page, size, null);
    }

    public Map<String, Object> tasks(int page, int size, String taskNoPrefix) {
        int safePage = Math.max(1, page);
        int safeSize = Math.max(1, Math.min(size, 100));
        String prefix = taskNoPrefix == null ? "" : taskNoPrefix.trim();
        String where = "";
        List<Object> countArgs = new ArrayList<>();
        if (!prefix.isEmpty()) {
            where = " WHERE t.task_no LIKE ?";
            countArgs.add(prefix + "%");
        }
        Long total = jdbc.queryForObject(
                "SELECT count(*) FROM t_fix_task t" + where, Long.class, countArgs.toArray());
        List<Object> listArgs = new ArrayList<>(countArgs);
        listArgs.add(safeSize);
        listArgs.add(com.alinksec.common.web.PageBounds.offset(safePage, safeSize));
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT t.id, t.task_no, t.name, t.type, t.status, t.created_at, t.started_at, t.finished_at,
                       t.created_by,t.approver,t.approver_id,t.approved,t.approved_by,t.approved_at,
                       t.window_start,t.window_end,t.dispatched_at,t.cancelled_by,t.failure_reason,
                       (SELECT count(*) FROM t_fix_record r WHERE r.task_id = t.id) AS total_records,
                       (SELECT count(*) FROM t_fix_record r WHERE r.task_id = t.id AND r.status = 1) AS ok_records,
                       (SELECT count(*) FROM t_fix_record r WHERE r.task_id = t.id AND r.status IN (2,3,5,8)) AS failed_records,
                       (SELECT count(*) FROM t_fix_record r WHERE r.task_id=t.id AND r.status IN (6,7)) AS pending_verification,
                       (SELECT count(*) FROM t_fix_record r LEFT JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND r.status = 0 AND (c.status IS NULL OR c.status = 0)) AS cmd_pending,
                       (SELECT count(*) FROM t_fix_record r JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND r.status = 0 AND c.status = 1) AS cmd_sent,
                       (SELECT count(*) FROM t_fix_record r JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND r.status = 0 AND c.status = 2) AS cmd_received,
                       (SELECT count(*) FROM t_fix_record r JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND r.status = 0 AND c.status = 3) AS cmd_running,
                       (SELECT count(*) FROM t_fix_record r JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND c.status = 6) AS cmd_timeout,
                       (SELECT count(*) FROM t_fix_record r JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND (c.status <> 0 OR COALESCE(c.retry_count, 0) > 0)) AS dispatched_records,
                       (SELECT count(*) FROM t_fix_record r LEFT JOIN t_command c ON c.cmd_id = r.command_id WHERE r.task_id = t.id AND r.status = 1 AND (t.status = 3 OR c.status = 6)) AS late_ok_records
                FROM t_fix_task t""" + where + " ORDER BY t.id DESC LIMIT ? OFFSET ?",
                listArgs.toArray());
        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    /** 任务明细：join 主机与基线项/漏洞信息（ref_type 区分） */
    public Map<String, Object> taskRecords(long taskId) {
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT r.id, r.agent_id, a.hostname, r.ref_id, r.ref_type,
                       COALESCE(i.code, v.cve_id,w.update_id)  AS code,
                       COALESCE(i.name,w.title, v.software || ' ' || COALESCE(v.installed_version,'') || ' → '
                                || COALESCE(v.fixed_version,'')) AS name,
                       COALESCE(i.category, '漏洞修复') AS category,
                       r.status, r.log, r.finished_at, r.created_at,r.command_id,r.reboot_required,r.verified,r.execution_evidence,
                       c.status AS command_status, c.retry_count AS command_retry_count,
                       CAST(c.result AS TEXT) AS command_result, c.created_at AS command_created_at,
                       c.sent_at AS command_sent_at, c.finished_at AS command_finished_at
                FROM t_fix_record r
                LEFT JOIN t_agent a ON a.agent_id = r.agent_id
                LEFT JOIN t_command c ON c.cmd_id = r.command_id
                LEFT JOIN t_baseline_item i ON (r.ref_type = 'baseline_item' AND i.id = CAST(r.ref_id AS BIGINT))
                LEFT JOIN t_vuln_finding v ON (r.ref_type = 'vuln_finding' AND v.id = CAST(r.ref_id AS BIGINT))
                LEFT JOIN t_windows_update_candidate w ON (r.ref_type='windows_update' AND w.id=CAST(r.ref_id AS BIGINT))
                WHERE r.task_id = ? ORDER BY a.hostname NULLS LAST, code
                """, taskId);
        Map<String, Object> task = jdbc.queryForMap(
                "SELECT id, task_no, name, type, status, created_by,approver,approver_id,approved,approved_by,approved_at,cancelled_by,failure_reason, "
                        + "window_start, window_end, dispatched_at, created_at, started_at, finished_at "
                        + "FROM t_fix_task WHERE id = ?",
                taskId);
        Map<String, Object> result = new HashMap<>();
        result.put("task", task);
        result.put("list", list);
        return result;
    }
}
