package com.alinksec.service.audit;

import com.alinksec.common.web.PageBounds;
import com.alinksec.service.config.DatabaseDialect;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * 平台操作审计（docs/01 §6.1 & BKL-035）：
 * 支持关键操作强制持久化、业务成败与命令关联追踪、写失败可观测指标与安全参数化查询。
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private static final Set<String> CRITICAL_ACTIONS = Set.of(
            "user_create", "user_update", "user_created", "user_updated", "password_changed", "jwt_sessions_revoke_all",
            "protect_rule_update", "protect_action", "host_isolate", "host_unisolate",
            "uninstall_token_arm", "enroll_token_create", "enroll_token_revoke",
            "agent_cert_rotate", "agent_identity_revoke", "agent_recovery_token_create",
            "upgrade_upload", "upgrade_dispatch",
            "virus_action", "fix_task_create", "fix_task_approve", "fix_task_cancel",
            "evidence_create", "evidence_download", "evidence_delete",
            "log_export", "log_detail",
            "report_export", "report_snapshot_export",
            "scap_export", "scap_package_download", "advisory_raw_read",
            "notify_channel_create", "notify_channel_update", "notify_channel_delete",
            "notify_channel_test", "notify_delivery_retry",
            "source_policy_update", "cve_decision", "ops_health_check", "ops_retention_run"
    );

    private final JdbcTemplate jdbc;
    private volatile PlatformTransactionManager transactionManager;
    private final AtomicLong totalRecorded = new AtomicLong();
    private final AtomicLong criticalRecorded = new AtomicLong();
    private final AtomicLong writeFailures = new AtomicLong();
    private final AtomicLong criticalWriteFailures = new AtomicLong();
    private volatile String lastFailureAt;
    private volatile String lastFailureAction;
    private volatile String lastFailureReason;

    public AuditService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Autowired(required = false)
    public void setTransactionManager(PlatformTransactionManager transactionManager) {
        this.transactionManager = transactionManager;
    }

    @FunctionalInterface
    public interface CriticalWork<T> {
        T execute() throws Exception;
    }

    public static Set<String> criticalActions() {
        return CRITICAL_ACTIONS;
    }

    public static boolean isCriticalAction(String action) {
        return action != null && CRITICAL_ACTIONS.contains(action);
    }

    /** 兼容旧调用方的尽力落库入口（非关键写入失败不阻塞请求，但记录可观测失败计数） */
    public void record(Long uid, String username, String method, String path,
                       String sourceIp, int status, int costMs) {
        record(AuditEntry.basic(uid, username, method, path, sourceIp, status, costMs));
    }

    /** 结构化审计落库：critical=true 时写失败抛出 AuditPersistenceException 拒绝业务放行 */
    public void record(AuditEntry entry) {
        if (entry == null) {
            return;
        }
        try {
            insertEntry(entry);
            recordSuccess(entry.critical());
        } catch (Exception e) {
            recordFailure(entry.action() != null ? entry.action() : entry.path(), entry.critical(), e);
            if (entry.critical()) {
                throw new AuditPersistenceException("关键操作审计写入失败，操作已拒绝", e);
            }
            log.warn("审计记录失败（不影响非关键业务）: action={} path={} err={}",
                    entry.action(), entry.path(), e.getMessage());
        }
    }

    /** 强制关键审计落库：写失败始终抛出 AuditPersistenceException */
    public void recordCritical(AuditEntry entry) {
        if (entry == null) {
            throw new AuditPersistenceException("关键操作审计内容不能为空");
        }
        record(entry.withCritical(true));
    }

    /** 在同一数据库事务中执行关键业务与其强制审计，审计落库失败则回滚业务与事务后动作。 */
    public <T> T runCritical(Supplier<T> work, Function<T, AuditEntry> entryBuilder) {
        PlatformTransactionManager manager = this.transactionManager;
        if (manager == null) {
            T result = work.get();
            recordCritical(entryBuilder.apply(result));
            return result;
        }
        return new TransactionTemplate(manager).execute(status -> {
            T result = work.get();
            recordCritical(entryBuilder.apply(result));
            return result;
        });
    }

    /** 在同一数据库事务中执行无返回值关键业务与其强制审计。 */
    public void runCritical(Runnable work, Supplier<AuditEntry> entryBuilder) {
        runCritical(() -> {
            work.run();
            return null;
        }, ignored -> entryBuilder.get());
    }

    /** 在同一数据库事务中执行可抛受检异常的关键业务与其强制审计。 */
    public <T> T runCriticalChecked(CriticalWork<T> work, Function<T, AuditEntry> entryBuilder) throws Exception {
        PlatformTransactionManager manager = this.transactionManager;
        if (manager == null) {
            T result = work.execute();
            recordCritical(entryBuilder.apply(result));
            return result;
        }
        try {
            return new TransactionTemplate(manager).execute(status -> {
                T result;
                try {
                    result = work.execute();
                } catch (RuntimeException e) {
                    throw e;
                } catch (Exception e) {
                    throw new CheckedWorkException(e);
                }
                recordCritical(entryBuilder.apply(result));
                return result;
            });
        } catch (CheckedWorkException wrapper) {
            throw wrapper.checked;
        }
    }

    private static final class CheckedWorkException extends RuntimeException {
        private final Exception checked;

        private CheckedWorkException(Exception checked) {
            super(checked);
            this.checked = checked;
        }
    }

    public void recordSuccess(boolean critical) {
        totalRecorded.incrementAndGet();
        if (critical) {
            criticalRecorded.incrementAndGet();
        }
    }

    public void recordFailure(String action, boolean critical, Throwable failure) {
        writeFailures.incrementAndGet();
        if (critical) {
            criticalWriteFailures.incrementAndGet();
        }
        lastFailureAt = Instant.now().toString();
        lastFailureAction = AuditEntry.sanitize(action, 64);
        String msg = failure == null ? "write_failed" : failure.getClass().getSimpleName();
        if (failure != null && failure.getMessage() != null && !failure.getMessage().isBlank()) {
            msg = msg + ": " + failure.getMessage();
        }
        lastFailureReason = AuditEntry.sanitize(msg, 200);
        if (critical) {
            log.error("关键操作审计落库失败: action={} reason={}", lastFailureAction, lastFailureReason);
        }
    }

    public Map<String, Object> health() {
        long failures = writeFailures.get();
        long critFailures = criticalWriteFailures.get();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("healthy", failures == 0 && critFailures == 0);
        out.put("totalRecorded", totalRecorded.get());
        out.put("criticalRecorded", criticalRecorded.get());
        out.put("writeFailures", failures);
        out.put("criticalWriteFailures", critFailures);
        out.put("lastFailureAt", lastFailureAt);
        out.put("lastFailureAction", lastFailureAction);
        out.put("lastFailureReason", lastFailureReason);
        out.put("criticalActions", CRITICAL_ACTIONS.stream().sorted().toList());
        return out;
    }

    /** 兼容旧 4 参审计查询 */
    public Map<String, Object> query(Long uid, String path, int page, int size) {
        return query(uid, path, null, null, null, null, null, page, size);
    }

    /** 参数化审计查询（绝不返回或查询 body_digest） */
    public Map<String, Object> query(Long uid, String path, String action, Boolean businessOk,
                                     Boolean critical, String commandId, String targetId,
                                     int page, int size) {
        int safePage = Math.max(1, page);
        int safeSize = Math.min(Math.max(1, size), 100);
        StringBuilder where = new StringBuilder(" WHERE 1=1");
        List<Object> args = new ArrayList<>();
        if (uid != null) {
            where.append(" AND uid = ?");
            args.add(uid);
        }
        if (path != null && !path.isBlank()) {
            where.append(" AND LOWER(path) LIKE LOWER(?)");
            args.add("%" + path.trim() + "%");
        }
        if (action != null && !action.isBlank()) {
            where.append(" AND action = ?");
            args.add(action.trim());
        }
        if (businessOk != null) {
            where.append(Boolean.TRUE.equals(businessOk) ? " AND business_ok = TRUE" : " AND business_ok = FALSE");
        }
        if (critical != null) {
            where.append(Boolean.TRUE.equals(critical) ? " AND critical = TRUE" : " AND critical = FALSE");
        }
        if (commandId != null && !commandId.isBlank()) {
            where.append(" AND command_id = ?");
            args.add(commandId.trim());
        }
        if (targetId != null && !targetId.isBlank()) {
            where.append(" AND target_id = ?");
            args.add(targetId.trim());
        }

        String countSql = "SELECT count(*) FROM t_audit_log" + where;
        int offset = PageBounds.offset(safePage, safeSize);
        String listSql = "SELECT id, uid, username, method, path, source_ip, status, cost_ms, created_at, "
                + "action, target_type, target_id, command_id, business_ok, error_code, critical, detail_summary "
                + "FROM t_audit_log" + where + " ORDER BY id DESC LIMIT " + safeSize + " OFFSET " + offset;

        Long total;
        List<Map<String, Object>> list;
        if (args.isEmpty()) {
            total = jdbc.queryForObject(countSql, Long.class);
            list = jdbc.queryForList(listSql);
        } else {
            Object[] params = args.toArray();
            total = jdbc.queryForObject(countSql, Long.class, params);
            list = jdbc.queryForList(listSql, params);
        }
        if (list != null) {
            for (Map<String, Object> row : list) {
                if (row.containsKey("critical") && row.get("critical") != null) {
                    row.put("critical", DatabaseDialect.readBoolean(row.get("critical")));
                }
                if (row.containsKey("business_ok") && row.get("business_ok") != null) {
                    row.put("business_ok", DatabaseDialect.readBoolean(row.get("business_ok")));
                }
            }
        }
        return Map.of(
                "total", total == null ? 0 : total,
                "list", list == null ? List.of() : list,
                "health", health()
        );
    }

    private void insertEntry(AuditEntry entry) {
        jdbc.update("""
                INSERT INTO t_audit_log (
                    uid, username, method, path, source_ip, status, cost_ms,
                    action, target_type, target_id, command_id, business_ok, error_code, critical, detail_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                entry.uid(), entry.username(), entry.method(), entry.path(),
                entry.sourceIp(), entry.status(), entry.costMs(),
                entry.action(), entry.targetType(), entry.targetId(), entry.commandId(),
                entry.businessOk(), entry.errorCode(), entry.critical(), entry.detailSummary());
    }
}
