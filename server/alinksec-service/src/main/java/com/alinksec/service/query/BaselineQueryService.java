package com.alinksec.service.query;

import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.common.util.JsonUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 基线核查查询：模板 / 任务 / 结果明细。
 */
@Service
public class BaselineQueryService {

    private final JdbcTemplate jdbc;
    private final DatabaseDialect database;

    public BaselineQueryService(JdbcTemplate jdbc, DatabaseDialect database) {
        this.jdbc = jdbc;
        this.database = database;
    }

    public List<Map<String, Object>> templates() {
        return jdbc.queryForList("""
                SELECT id, code, name, standard, os_type, version, item_count, enabled, package_id, os_version_pattern
                FROM t_baseline_template ORDER BY id
                """);
    }

    /** 系统与基线标准覆盖矩阵（BKL-022）：区分已发布模板匹配主机与未覆盖发行版/版本。 */
    public Map<String, Object> osCoverageMatrix() {
        List<Map<String, Object>> enabledTemplates = jdbc.queryForList("""
                SELECT id, code, name, standard, os_type, version, item_count, os_version_pattern
                FROM t_baseline_template WHERE enabled = TRUE ORDER BY id
                """);
        record CompiledTemplate(int osType, String code, String name, String standard, com.google.re2j.Pattern pattern) {}
        List<CompiledTemplate> compiled = new java.util.ArrayList<>();
        for (Map<String, Object> tpl : enabledTemplates) {
            int osType = ((Number) tpl.get("os_type")).intValue();
            String raw = tpl.get("os_version_pattern") == null ? "" : tpl.get("os_version_pattern").toString().trim();
            com.google.re2j.Pattern pat = null;
            if (!raw.isEmpty()) {
                try { pat = com.google.re2j.Pattern.compile(raw); } catch (RuntimeException ignored) { pat = null; }
            }
            compiled.add(new CompiledTemplate(osType, String.valueOf(tpl.get("code")), String.valueOf(tpl.get("name")), String.valueOf(tpl.getOrDefault("standard", "")), pat));
        }

        List<Map<String, Object>> hosts = jdbc.queryForList("""
                SELECT agent_id, os_type, COALESCE(os_version, '') AS os_version
                FROM t_agent WHERE deleted = FALSE AND status <> 4 ORDER BY os_type, os_version, agent_id
                """);
        Map<String, Map<String, Object>> groups = new java.util.LinkedHashMap<>();
        int coveredTotal = 0;
        for (Map<String, Object> host : hosts) {
            int osType = ((Number) host.get("os_type")).intValue();
            String osVersion = String.valueOf(host.getOrDefault("os_version", "")).trim();
            String displayVersion = osVersion.isEmpty() ? "未上报版本" : osVersion;
            List<String> matched = new java.util.ArrayList<>();
            for (CompiledTemplate ct : compiled) {
                if (ct.osType() != osType) continue;
                if (ct.pattern() == null || ct.pattern().matches(osVersion)) {
                    matched.add(ct.code());
                }
            }
            boolean covered = !matched.isEmpty();
            if (covered) coveredTotal++;
            String key = osType + "|" + displayVersion;
            Map<String, Object> row = groups.computeIfAbsent(key, k -> {
                Map<String, Object> entry = new java.util.LinkedHashMap<>();
                entry.put("os_type", osType);
                entry.put("os_version", displayVersion);
                entry.put("host_count", 0);
                entry.put("covered_hosts", 0);
                entry.put("uncovered_hosts", 0);
                entry.put("matched_templates", matched);
                entry.put("coverage_status", covered ? "covered" : "uncovered");
                return entry;
            });
            row.put("host_count", ((Number) row.get("host_count")).intValue() + 1);
            if (covered) row.put("covered_hosts", ((Number) row.get("covered_hosts")).intValue() + 1);
            else row.put("uncovered_hosts", ((Number) row.get("uncovered_hosts")).intValue() + 1);
        }

        Map<String, Object> result = new java.util.LinkedHashMap<>();
        result.put("published_templates", enabledTemplates.size());
        result.put("total_hosts", hosts.size());
        result.put("covered_hosts", coveredTotal);
        result.put("uncovered_hosts", Math.max(0, hosts.size() - coveredTotal));
        result.put("distro_matrix", List.copyOf(groups.values()));
        result.put("built_in_scope", List.of(
                Map.of("platform", "Ubuntu 24.04 LTS", "os_type", 1, "standard", "GB/T 22239-2019 (L2/L3)", "status", "built_in_pack", "note", "内置等保 2.0 完整宿主检查包，需审核、测试后发布"),
                Map.of("platform", "Windows 10/11、Server 2019/2022/2025", "os_type", 2, "standard", "GB/T 22239-2019 (L2/L3)", "status", "built_in_pack", "note", "内置等保 2.0 宿主检查包，含本地安全策略与审计边界"),
                Map.of("platform", "其他 Linux（Debian/RHEL/Rocky/CentOS/UOS/麒麟等）及 CIS", "os_type", 1, "standard", "按目标系统导入候选包", "status", "requires_candidate_pack", "note", "未内置全系统完整合规包；未匹配发行版标记为未覆盖，不冒充完整合规")
        ));
        result.put("scope_note", "当前完整内置 Linux 合规包主要面向 Ubuntu 24.04 LTS，Windows 面向 10/11 与 Server 2019/2022/2025；其他发行版或 CIS 基线须导入对应候选包并完成原生测试。");
        return result;
    }

    public Map<String, Object> templateItems(long templateId, String category, Integer severity) {
        StringBuilder where = new StringBuilder(" WHERE template_id = ?");
        List<Object> args = new java.util.ArrayList<>();
        args.add(templateId);
        if (category != null && !category.isBlank()) {
            where.append(" AND category = ?");
            args.add(category.trim());
        }
        if (severity != null) {
            where.append(" AND severity >= ?");
            args.add(severity);
        }
        Long total = jdbc.queryForObject(
                "SELECT count(*) FROM t_baseline_item" + where, Long.class, args.toArray());
        List<Map<String, Object>> items = jdbc.queryForList("""
                SELECT id, code, name, category, severity, CAST("check" AS TEXT) AS "check",
                       remediation, CAST(fix_spec AS TEXT) AS fix_spec, enabled
                FROM t_baseline_item""" + where + " ORDER BY code", args.toArray());
        Map<String, Object> result = new HashMap<>();
        result.put("list", items);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    public Map<String, Object> tasks(int page, int size) {
        Long total = jdbc.queryForObject("SELECT count(*) FROM t_baseline_task", Long.class);
        List<Map<String, Object>> list = jdbc.queryForList("""
                SELECT t.id, t.task_no, t.name, CAST(t.template_ids AS TEXT) AS template_ids, t.status, t.progress,
                       (SELECT count(*) FROM t_baseline_summary s WHERE s.task_id = t.id) AS agent_count,
                       (SELECT ROUND(AVG(s.score), 2) FROM t_baseline_summary s WHERE s.task_id = t.id) AS avg_score,
                       t.created_at, t.started_at, t.finished_at
                FROM t_baseline_task t ORDER BY t.id DESC LIMIT ? OFFSET ?
                """, size, com.alinksec.common.web.PageBounds.offset(page,size));
        list.forEach(this::normalizeTemplateIds);
        Map<String, Object> result = new HashMap<>();
        result.put("list", list);
        result.put("total", total == null ? 0 : total);
        return result;
    }

    /** 任务详情：按主机汇总 */
    public Map<String, Object> taskDetail(long taskId) {
        List<Map<String, Object>> task = jdbc.queryForList("""
                SELECT t.id, t.task_no, t.name, CAST(t.template_ids AS TEXT) AS template_ids, t.status, t.progress,
                       CAST(t.scope AS TEXT) AS scope, t.created_at, t.started_at, t.finished_at
                FROM t_baseline_task t WHERE t.id = ?
                """, taskId);
        if (task.isEmpty()) {
            return null;
        }
        normalizeTemplateIds(task.get(0));
        List<Map<String, Object>> hosts = jdbc.queryForList("""
                SELECT s.agent_id, a.hostname, a.ip, s.total, s.passed_count, s.failed_count, s.error_count, s.legacy_count,
                       s.score, s.checked_at
                FROM t_baseline_summary s
                LEFT JOIN t_agent a ON a.agent_id = s.agent_id
                WHERE s.task_id = ?
                ORDER BY s.score ASC
                """, taskId);
        Map<String, Object> result = new HashMap<>();
        result.put("task", task.get(0));
        result.put("hosts", hosts);
        result.put("templates", jdbc.queryForList("SELECT * FROM t_baseline_task_template WHERE task_id=? ORDER BY template_id", taskId));
        return result;
    }

    /** Return plain IDs, never a PostgreSQL JDBC array and its connection internals. */
    private void normalizeTemplateIds(Map<String, Object> task) {
        String encoded = String.valueOf(task.get("template_ids"));
        var values = JsonUtils.read(database.isSqlite() ? encoded : encoded.replace('{', '[').replace('}', ']'));
        List<Long> ids = new java.util.ArrayList<>();
        values.forEach(value -> ids.add(value.longValue()));
        task.put("template_ids", ids);
    }

    /** 单机核查明细（含模板项信息；fixable = fix_spec 非空且 risk=auto，一键修复入口用） */
    public List<Map<String, Object>> taskAgentItems(long taskId, String agentId, Boolean passed) {
        StringBuilder where = new StringBuilder(" WHERE r.task_id = ? AND r.agent_id = ?");
        List<Object> args = new java.util.ArrayList<>();
        args.add(taskId);
        args.add(agentId == null ? "" : agentId);
        if (passed != null) {
            where.append(" AND r.passed = ?");
            args.add(passed);
        }
        String sql = ("""
                SELECT i.id AS item_id, i.code, i.name, i.category, i.severity, r.passed, r.actual, r.message,r.execution_status,r.duration_ms,
                       r.checked_at, i.rule_id, i.template_version, i.package_id, i.content_sha256, CAST(i.fix_spec AS TEXT) AS fix_spec,
                       (NOT r.passed AND r.execution_status <> 'error' AND i.fix_current AND i.fix_spec IS NOT NULL
                        AND CAST(i.fix_spec AS TEXT) NOT IN ('null', '')
                        AND COALESCE(%s, 'auto') <> 'manual') AS fixable
                FROM t_baseline_result r
                JOIN v_baseline_result_definition i ON i.result_id = r.id""" + where
                + " ORDER BY i.severity DESC, i.code")
                .formatted(database.isSqlite() ? "json_extract(i.fix_spec, '$.risk')" : "CAST(i.fix_spec AS JSONB)->>'risk'");
        return jdbc.queryForList(sql, args.toArray());
    }

    /** 类别维度失败统计（雷达图/柱状图） */
    public List<Map<String, Object>> taskCategoryStats(long taskId) {
        return jdbc.queryForList("""
                SELECT i.category, count(*) AS total,
                       SUM(CASE WHEN r.execution_status='pass' THEN 1 ELSE 0 END) AS passed,
                       SUM(CASE WHEN r.execution_status='fail' THEN 1 ELSE 0 END) AS failed,
                       SUM(CASE WHEN r.execution_status='error' THEN 1 ELSE 0 END) AS errors,
                       SUM(CASE WHEN r.execution_status='legacy' THEN 1 ELSE 0 END) AS legacy
                FROM t_baseline_result r JOIN v_baseline_result_definition i ON i.result_id = r.id
                WHERE r.task_id = ?
                GROUP BY i.category ORDER BY i.category
                """, taskId);
    }

    /** 最新任务按主机汇总（含严重度分布），供基线页首屏 */
    public Map<String, Object> latestTaskRows() {
        List<Map<String, Object>> tasks = jdbc.queryForList(
                "SELECT id, task_no, name, status, progress FROM t_baseline_task ORDER BY id DESC LIMIT 1");
        if (tasks.isEmpty()) {
            return Map.of("list", List.of(), "total", 0);
        }
        return taskRows(tasks.get(0));
    }

    public Map<String, Object> taskRows(long taskId) {
        var tasks = jdbc.queryForList("SELECT id, task_no, name, status, progress FROM t_baseline_task WHERE id=?", taskId);
        if (tasks.isEmpty()) throw new IllegalArgumentException("核查任务不存在");
        return taskRows(tasks.get(0));
    }

    private Map<String, Object> taskRows(Map<String, Object> task) {
        long taskId = ((Number) task.get("id")).longValue();
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT s.agent_id, a.hostname, t.name AS tpl, s.total, s.passed_count, s.failed_count,s.error_count,s.legacy_count,
                       s.score, s.checked_at,
                       SUM(CASE WHEN r.execution_status='fail' AND i.severity = 4 THEN 1 ELSE 0 END) AS c,
                       SUM(CASE WHEN r.execution_status='fail' AND i.severity = 3 THEN 1 ELSE 0 END) AS h,
                       SUM(CASE WHEN r.execution_status='fail' AND i.severity = 2 THEN 1 ELSE 0 END) AS m,
                       SUM(CASE WHEN r.execution_status='fail' AND i.severity = 1 THEN 1 ELSE 0 END) AS l
                FROM t_baseline_summary s
                JOIN t_agent a ON a.agent_id = s.agent_id
                JOIN t_baseline_task t ON t.id = s.task_id
                LEFT JOIN t_baseline_result r ON r.task_id = s.task_id AND r.agent_id = s.agent_id
                LEFT JOIN v_baseline_result_definition i ON i.result_id = r.id
                WHERE s.task_id = ?
                GROUP BY s.agent_id, a.hostname, t.name, s.total, s.passed_count, s.failed_count,s.error_count,s.legacy_count,
                         s.score, s.checked_at
                ORDER BY s.score ASC
                """, taskId);
        Map<String, Object> result = new HashMap<>();
        result.put("taskId", taskId);
        result.put("task", task);
        result.put("list", rows);
        result.put("total", rows.size());
        return result;
    }
}
