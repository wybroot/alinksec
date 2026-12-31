package com.alinksec.service.ops;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.Command;
import com.alinksec.service.cluster.ClusterSlots;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.evidence.EvidenceService;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.log.LogBatchService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.zip.GZIPOutputStream;

/**
 * 全平台数据保留生命周期、物理容量监控、压缩归档（SHA-256 校验）与引用安全清理服务（BKL-047）。
 */
@Service
public class DataRetentionService {

    private static final Logger log = LoggerFactory.getLogger(DataRetentionService.class);

    public static final List<String> DOMAINS = List.of(
            "audit_logs", "alerts", "raw_logs", "commands", "tasks", "reports", "evidence", "artifacts"
    );

    private static final Set<String> VALID_DOMAINS = Set.copyOf(DOMAINS);

    // Repair references are text, while finding IDs are numeric on PostgreSQL.
    private static final String SCAN_HAS_REPAIR = """
            EXISTS (
              SELECT 1 FROM t_vuln_finding vf
              JOIN t_fix_record fr ON fr.ref_type = 'vuln_finding' AND fr.ref_id = CAST(vf.id AS TEXT)
              WHERE vf.task_id = t.id
            )
            """;

    private final RetentionProperties props;
    private final JdbcTemplate jdbc;
    private final DatabaseDialect dialect;
    private final AlinkSecProperties appProps;
    private final LibraryProperties libraryProps;
    private final TransactionTemplate tx;
    private final TransactionTemplate auditRunTx;
    private final Clock clock;
    private volatile ClusterSlots clusterSlots;

    @Autowired
    public DataRetentionService(
            RetentionProperties props,
            JdbcTemplate jdbc,
            DatabaseDialect dialect,
            AlinkSecProperties appProps,
            LibraryProperties libraryProps,
            PlatformTransactionManager transactionManager) {
        this(props, jdbc, dialect, appProps, libraryProps, transactionManager, Clock.systemUTC());
    }

    public DataRetentionService(
            RetentionProperties props,
            JdbcTemplate jdbc,
            DatabaseDialect dialect,
            AlinkSecProperties appProps,
            LibraryProperties libraryProps,
            PlatformTransactionManager transactionManager,
            Clock clock) {
        this.props = props;
        this.jdbc = jdbc;
        this.dialect = dialect;
        this.appProps = appProps;
        this.libraryProps = libraryProps;
        this.tx = new TransactionTemplate(transactionManager);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_NESTED);
        this.auditRunTx = new TransactionTemplate(transactionManager);
        this.auditRunTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRED);
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Autowired(required = false)
    public void setClusterSlots(ClusterSlots clusterSlots) {
        this.clusterSlots = clusterSlots;
    }

    @Scheduled(fixedDelayString = "${alinksec.retention.poll-interval-ms:3600000}", initialDelay = 120_000L)
    public void scheduledRun() {
        if (!props.isEnabled()) {
            return;
        }
        if (clusterSlots != null) {
            clusterSlots.once("data-retention-cleanup", clusterSlots.intervalSlot(props.getPollIntervalMs()),
                    () -> run("all", "scheduled", false));
        } else {
            run("all", "scheduled", false);
        }
    }

    public Map<String, Object> overview() {
        Instant now = clock.instant();
        long nowMs = now.toEpochMilli();
        Map<String, Map<String, Object>> latestRuns = latestRunsByDomain();
        List<Map<String, Object>> domains = new ArrayList<>(DOMAINS.size());
        long totalExpiredBacklog = 0L;
        int maxQuotaPercent = 0;
        long failedDomains = 0L;

        for (String domain : DOMAINS) {
            Map<String, Object> d = domainSnapshot(domain, now, nowMs, latestRuns.get(domain));
            domains.add(d);
            totalExpiredBacklog += asLong(d.get("expiredRowsPending"));
            maxQuotaPercent = Math.max(maxQuotaPercent, asInt(d.get("quotaPercent")));
            Map<String, Object> lastRun = castMap(d.get("lastRun"));
            if (lastRun != null && "failed".equals(lastRun.get("status"))) {
                failedDomains++;
            }
        }

        long archiveStorageBytes = computeDirectoryBytes(Path.of(props.getArchiveDir()));
        String overallStatus = "ok";
        if (failedDomains > 0L
                || maxQuotaPercent >= props.getQuotaCritPercent()
                || totalExpiredBacklog >= props.getLagCritRows()) {
            overallStatus = "critical";
        } else if (maxQuotaPercent >= props.getQuotaWarnPercent()
                || totalExpiredBacklog >= props.getLagWarnRows()) {
            overallStatus = "degraded";
        }

        List<Map<String, Object>> recentRuns = jdbc.queryForList("""
                SELECT id, domain, trigger_type, status, dry_run, archive_path, archive_sha256,
                       archived_rows, deleted_rows, reclaimed_bytes, skipped_referenced_rows,
                       error, started_at_ms, finished_at_ms
                FROM t_retention_run
                ORDER BY started_at_ms DESC, id DESC
                LIMIT 30
                """);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("checkedAt", now.toString());
        out.put("enabled", props.isEnabled());
        out.put("archiveDir", props.getArchiveDir());
        out.put("archiveStorageBytes", archiveStorageBytes);
        out.put("overallStatus", overallStatus);
        out.put("totalExpiredBacklog", totalExpiredBacklog);
        out.put("maxQuotaPercent", maxQuotaPercent);
        out.put("failedDomains", failedDomains);
        out.put("thresholds", Map.of(
                "quotaWarnPercent", props.getQuotaWarnPercent(),
                "quotaCritPercent", props.getQuotaCritPercent(),
                "lagWarnRows", props.getLagWarnRows(),
                "lagCritRows", props.getLagCritRows()
        ));
        out.put("domains", domains);
        out.put("runs", recentRuns);
        return out;
    }

    public static String normalizeDomain(String domain) {
        String normalized = domain == null || domain.isBlank() ? "all" : domain.trim().toLowerCase(Locale.ROOT);
        if (!"all".equals(normalized) && !VALID_DOMAINS.contains(normalized)) {
            throw new IllegalArgumentException("不支持的保留清理域: " + normalized);
        }
        return normalized;
    }

    public Map<String, Object> run(String domain, String triggerType, boolean dryRun) {
        String normalized = normalizeDomain(domain);
        String trigger = (triggerType == null || triggerType.isBlank()) ? "manual" : triggerType.trim();
        List<String> targets = "all".equals(normalized) ? DOMAINS : List.of(normalized);
        List<Map<String, Object>> results = new ArrayList<>(targets.size());
        for (String target : targets) {
            results.add(runDomain(target, trigger, dryRun));
        }
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("domain", normalized);
        response.put("triggerType", trigger);
        response.put("dryRun", dryRun);
        response.put("results", results);
        response.put("overview", overview());
        return response;
    }

    private record DomainOutcome(
            long archivedRows,
            long deletedRows,
            long reclaimedBytes,
            long skippedReferencedRows,
            String archivePath,
            String archiveSha256
    ) {
        static DomainOutcome empty() {
            return new DomainOutcome(0L, 0L, 0L, 0L, null, null);
        }
    }

    private Map<String, Object> runDomain(String domain, String triggerType, boolean dryRun) {
        String runId = UUID.randomUUID().toString();
        long startedMs = clock.millis();
        Instant now = Instant.ofEpochMilli(startedMs);

        String status = dryRun ? "dry_run" : "succeeded";
        String error = null;
        DomainOutcome outcome = DomainOutcome.empty();

        try {
            DomainOutcome computed = tx.execute(txStatus -> switch (domain) {
                case "audit_logs" -> cleanAuditLogs(runId, now, dryRun);
                case "alerts" -> cleanAlerts(runId, now, dryRun);
                case "raw_logs" -> cleanRawLogs(runId, now, dryRun);
                case "commands" -> cleanCommands(now, dryRun);
                case "tasks" -> cleanTasks(now, dryRun);
                case "reports" -> cleanReports(startedMs, dryRun);
                case "evidence" -> cleanEvidence(startedMs, dryRun);
                case "artifacts" -> cleanArtifacts(now, dryRun);
                default -> DomainOutcome.empty();
            });
            if (computed != null) {
                outcome = computed;
            }
        } catch (RuntimeException failure) {
            status = "failed";
            error = sanitizeError(failure);
            log.warn("数据保留清理失败: domain={} dryRun={} err={}", domain, dryRun, error);
        }

        long finishedMs = Math.max(startedMs, clock.millis());
        final String finalStatus = status;
        final String finalError = error;
        final DomainOutcome finalOutcome = outcome;

        auditRunTx.executeWithoutResult(s -> jdbc.update("""
                INSERT INTO t_retention_run (
                  id, domain, trigger_type, status, dry_run, archive_path, archive_sha256,
                  archived_rows, deleted_rows, reclaimed_bytes, skipped_referenced_rows,
                  error, started_at_ms, finished_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                runId, domain, triggerType, finalStatus, dryRun,
                finalOutcome.archivePath(), finalOutcome.archiveSha256(),
                finalOutcome.archivedRows(), finalOutcome.deletedRows(),
                finalOutcome.reclaimedBytes(), finalOutcome.skippedReferencedRows(),
                finalError, startedMs, finishedMs));

        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", runId);
        row.put("domain", domain);
        row.put("triggerType", triggerType);
        row.put("status", finalStatus);
        row.put("dryRun", dryRun);
        row.put("archivedRows", finalOutcome.archivedRows());
        row.put("deletedRows", finalOutcome.deletedRows());
        row.put("reclaimedBytes", finalOutcome.reclaimedBytes());
        row.put("skippedReferencedRows", finalOutcome.skippedReferencedRows());
        row.put("archivePath", finalOutcome.archivePath());
        row.put("archiveSha256", finalOutcome.archiveSha256());
        row.put("error", finalError);
        row.put("startedAtMs", startedMs);
        row.put("finishedAtMs", finishedMs);
        return row;
    }

    private DomainOutcome cleanAuditLogs(String runId, Instant now, boolean dryRun) {
        Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(props.getAuditRetentionDays())));
        int limit = props.getBatchDeleteSize();
        List<Map<String, Object>> candidates = jdbc.queryForList("""
                SELECT id, uid, username, method, path, source_ip, status, cost_ms,
                       action, target_type, target_id, command_id, business_ok, error_code,
                       critical, detail_summary, created_at
                FROM t_audit_log
                WHERE %s
                ORDER BY created_at ASC, id ASC
                LIMIT ?
                """.formatted(beforeSql("created_at")), cutoff, limit);
        if (candidates.isEmpty()) {
            return DomainOutcome.empty();
        }
        long estBytes = candidates.size() * 384L;
        if (dryRun) {
            return new DomainOutcome(props.isAuditArchiveBeforeDelete() ? candidates.size() : 0L,
                    candidates.size(), estBytes, 0L, null, null);
        }
        String archivePath = null;
        String archiveSha = null;
        long archived = 0L;
        if (props.isAuditArchiveBeforeDelete()) {
            ArchiveResult ar = writeArchive("audit_logs", runId, now, candidates);
            archivePath = ar.path();
            archiveSha = ar.sha256();
            archived = candidates.size();
        }
        Object[] ids = candidates.stream().map(r -> r.get("id")).toArray();
        int deleted = jdbc.update("DELETE FROM t_audit_log WHERE id IN ("
                + DatabaseDialect.placeholders(ids.length) + ")", ids);
        return new DomainOutcome(archived, deleted, estBytes, 0L, archivePath, archiveSha);
    }

    private DomainOutcome cleanAlerts(String runId, Instant now, boolean dryRun) {
        Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(props.getAlertRetentionDays())));
        int limit = props.getBatchDeleteSize();
        List<Map<String, Object>> candidates = jdbc.queryForList("""
                SELECT id, alert_no, agent_id, rule_id, event_type, severity, severity_source,
                       title, CAST(detail AS TEXT) AS detail, action_taken, status, count,
                       first_time, last_time, handle_remark, handled_by, handled_at
                FROM t_alert
                WHERE status IN (2, 3) AND %s
                ORDER BY last_time ASC, id ASC
                LIMIT ?
                """.formatted(beforeSql("last_time")), cutoff, limit);

        List<Map<String, Object>> orphanDeliveries = jdbc.queryForList("""
                SELECT d.id
                FROM t_alert_notify_delivery d
                WHERE d.attempted_at IS NOT NULL AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_alert a WHERE a.alert_no = d.alert_no AND a.status IN (0, 1))
                LIMIT ?
                """.formatted(beforeSql("d.attempted_at")), cutoff, limit);

        if (candidates.isEmpty() && orphanDeliveries.isEmpty()) {
            return DomainOutcome.empty();
        }
        long estBytes = candidates.size() * 768L + orphanDeliveries.size() * 256L;
        if (dryRun) {
            return new DomainOutcome(
                    props.isAlertArchiveBeforeDelete() ? candidates.size() : 0L,
                    candidates.size() + orphanDeliveries.size(),
                    estBytes, 0L, null, null);
        }
        String archivePath = null;
        String archiveSha = null;
        long archived = 0L;
        if (!candidates.isEmpty() && props.isAlertArchiveBeforeDelete()) {
            ArchiveResult ar = writeArchive("alerts", runId, now, candidates);
            archivePath = ar.path();
            archiveSha = ar.sha256();
            archived = candidates.size();
        }
        long deleted = 0L;
        if (!candidates.isEmpty()) {
            Object[] alertNos = candidates.stream().map(r -> r.get("alert_no")).toArray();
            deleted += jdbc.update("DELETE FROM t_alert_notify_delivery WHERE alert_no IN ("
                    + DatabaseDialect.placeholders(alertNos.length) + ")", alertNos);
            Object[] ids = candidates.stream().map(r -> r.get("id")).toArray();
            deleted += jdbc.update("DELETE FROM t_alert WHERE id IN ("
                    + DatabaseDialect.placeholders(ids.length) + ")", ids);
        }
        if (!orphanDeliveries.isEmpty()) {
            Object[] dIds = orphanDeliveries.stream().map(r -> r.get("id")).toArray();
            deleted += jdbc.update("DELETE FROM t_alert_notify_delivery WHERE id IN ("
                    + DatabaseDialect.placeholders(dIds.length) + ")", dIds);
        }
        return new DomainOutcome(archived, deleted, estBytes, 0L, archivePath, archiveSha);
    }

    private DomainOutcome cleanRawLogs(String runId, Instant now, boolean dryRun) {
        Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(props.getRawLogRetentionDays())));
        int limit = props.getBatchDeleteSize();
        LogBatchService.gate(jdbc);
        List<Map<String, Object>> candidates = jdbc.queryForList("""
                SELECT id, agent_id, source, content, raw_content, CAST(fields AS TEXT) AS fields, log_ts,
                       event_key, content_sha256, time_kind, stored_bytes, created_at
                FROM t_agent_log
                WHERE %s
                ORDER BY created_at ASC, id ASC
                LIMIT ?
                """.formatted(beforeSql("created_at")), cutoff, limit);
        if (candidates.isEmpty()) {
            return DomainOutcome.empty();
        }
        long bytes = candidates.stream().mapToLong(r -> asLong(r.get("stored_bytes"))).sum();
        if (dryRun) {
            return new DomainOutcome(props.isRawLogArchiveBeforeDelete() ? candidates.size() : 0L,
                    candidates.size(), bytes, 0L, null, null);
        }
        String archivePath = null;
        String archiveSha = null;
        long archived = 0L;
        if (props.isRawLogArchiveBeforeDelete()) {
            ArchiveResult ar = writeArchive("raw_logs", runId, now, candidates);
            archivePath = ar.path();
            archiveSha = ar.sha256();
            archived = candidates.size();
        }
        Object[] ids = candidates.stream().map(r -> r.get("id")).toArray();
        int deleted = jdbc.update("DELETE FROM t_agent_log WHERE id IN ("
                + DatabaseDialect.placeholders(ids.length) + ")", ids);
        jdbc.update("""
                UPDATE t_agent_log_state
                SET retained_rows = CASE WHEN retained_rows >= ? THEN retained_rows - ? ELSE 0 END,
                    retained_bytes = CASE WHEN retained_bytes >= ? THEN retained_bytes - ? ELSE 0 END
                WHERE id = 1
                """, deleted, deleted, bytes, bytes);
        return new DomainOutcome(archived, deleted, bytes, 0L, archivePath, archiveSha);
    }

    private DomainOutcome cleanCommands(Instant now, boolean dryRun) {
        Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(props.getCommandRetentionDays())));
        int limit = props.getBatchDeleteSize();

        List<String> deletableCmdIds = jdbc.queryForList("""
                SELECT c.cmd_id
                FROM t_command c
                WHERE c.status IN (4, 5, 6) AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_fix_record r WHERE r.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_scan_task_agent s WHERE s.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_virus_task_agent v WHERE v.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_virus_action_evidence va WHERE va.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_scap_task_agent sc WHERE sc.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_windows_update_scan wu WHERE wu.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_evidence_request er WHERE er.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_agent_cert ac WHERE ac.command_id = c.cmd_id)
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log al WHERE al.command_id = c.cmd_id)
                ORDER BY c.created_at ASC, c.id ASC
                LIMIT ?
                """.formatted(beforeSql("c.created_at")), String.class, cutoff, limit);

        long skippedReferenced = countLong("""
                SELECT COUNT(*)
                FROM t_command c
                WHERE c.status IN (4, 5, 6) AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_fix_record r WHERE r.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_scan_task_agent s WHERE s.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_virus_task_agent v WHERE v.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_virus_action_evidence va WHERE va.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_scap_task_agent sc WHERE sc.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_windows_update_scan wu WHERE wu.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_evidence_request er WHERE er.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_agent_cert ac WHERE ac.command_id = c.cmd_id)
                    OR EXISTS (SELECT 1 FROM t_audit_log al WHERE al.command_id = c.cmd_id)
                  )
                """.formatted(beforeSql("c.created_at")), cutoff);

        Object tokenCutoff = dialect.timestamp(now.minus(Duration.ofHours(24)));
        Object dedupCutoff = dialect.timestamp(now);
        long expiredTokens = countLong("SELECT COUNT(*) FROM t_agent_download_token WHERE " + beforeSql("expire_at"), tokenCutoff);
        long expiredDedup = countLong("SELECT COUNT(*) FROM t_report_dedup WHERE " + beforeSql("expire_at"), dedupCutoff);

        long totalCandidates = deletableCmdIds.size() + expiredTokens + expiredDedup;
        long estBytes = deletableCmdIds.size() * 512L + (expiredTokens + expiredDedup) * 128L;
        if (dryRun || totalCandidates == 0L) {
            return new DomainOutcome(0L, totalCandidates, estBytes, skippedReferenced, null, null);
        }
        long deleted = 0L;
        if (!deletableCmdIds.isEmpty()) {
            deleted += jdbc.update("DELETE FROM t_command WHERE cmd_id IN ("
                    + DatabaseDialect.placeholders(deletableCmdIds.size()) + ")", deletableCmdIds.toArray());
        }
        deleted += jdbc.update("DELETE FROM t_agent_download_token WHERE " + beforeSql("expire_at"), tokenCutoff);
        deleted += jdbc.update("DELETE FROM t_report_dedup WHERE " + beforeSql("expire_at"), dedupCutoff);
        return new DomainOutcome(0L, deleted, estBytes, skippedReferenced, null, null);
    }

    private DomainOutcome cleanTasks(Instant now, boolean dryRun) {
        Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(props.getTaskRetentionDays())));
        int limit = Math.max(10, props.getBatchDeleteSize() / 5);

        List<Long> baselineIds = jdbc.queryForList("""
                SELECT t.id FROM t_baseline_task t
                WHERE t.status IN (2, 3, 4) AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_baseline_package p WHERE p.test_task_id = t.id)
                  AND NOT EXISTS (SELECT 1 FROM t_baseline_compliance_review r WHERE r.task_id = t.id)
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'baseline_task' AND a.target_id = CAST(t.id AS TEXT))
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT ?
                """.formatted(beforeSql("t.created_at")), Long.class, cutoff, limit);

        long skippedBaseline = countLong("""
                SELECT COUNT(*) FROM t_baseline_task t
                WHERE t.status IN (2, 3, 4) AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_baseline_package p WHERE p.test_task_id = t.id)
                    OR EXISTS (SELECT 1 FROM t_baseline_compliance_review r WHERE r.task_id = t.id)
                    OR EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'baseline_task' AND a.target_id = CAST(t.id AS TEXT))
                  )
                """.formatted(beforeSql("t.created_at")), cutoff);

        List<Long> scanIds = jdbc.queryForList("""
                SELECT t.id FROM t_scan_task t
                WHERE t.status IN (2, 3) AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'scan_task' AND a.target_id = CAST(t.id AS TEXT))
                  AND NOT %s
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT ?
                """.formatted(beforeSql("t.created_at"), SCAN_HAS_REPAIR), Long.class, cutoff, limit);

        long skippedScan = countLong("""
                SELECT COUNT(*) FROM t_scan_task t
                WHERE t.status IN (2, 3) AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'scan_task' AND a.target_id = CAST(t.id AS TEXT))
                    OR %s
                  )
                """.formatted(beforeSql("t.created_at"), SCAN_HAS_REPAIR), cutoff);

        List<Long> virusIds = jdbc.queryForList("""
                SELECT t.id FROM t_virus_scan_task t
                WHERE t.status IN (2, 3) AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'virus_task' AND a.target_id = CAST(t.id AS TEXT))
                  AND NOT EXISTS (
                    SELECT 1 FROM t_virus_finding vf
                    WHERE vf.task_id = t.id
                      AND (
                        EXISTS (SELECT 1 FROM t_virus_action_evidence vae WHERE vae.finding_id = vf.id)
                        OR EXISTS (SELECT 1 FROM t_evidence_request er WHERE er.finding_id = vf.id)
                      )
                  )
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT ?
                """.formatted(beforeSql("t.created_at")), Long.class, cutoff, limit);

        long skippedVirus = countLong("""
                SELECT COUNT(*) FROM t_virus_scan_task t
                WHERE t.status IN (2, 3) AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'virus_task' AND a.target_id = CAST(t.id AS TEXT))
                    OR EXISTS (
                      SELECT 1 FROM t_virus_finding vf
                      WHERE vf.task_id = t.id
                        AND (
                          EXISTS (SELECT 1 FROM t_virus_action_evidence vae WHERE vae.finding_id = vf.id)
                          OR EXISTS (SELECT 1 FROM t_evidence_request er WHERE er.finding_id = vf.id)
                        )
                    )
                  )
                """.formatted(beforeSql("t.created_at")), cutoff);

        List<Long> fixIds = jdbc.queryForList("""
                SELECT t.id FROM t_fix_task t
                WHERE t.status IN (2, 3, 4) AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type IN ('fix_task','vuln_fix') AND a.target_id = CAST(t.id AS TEXT))
                  AND NOT EXISTS (SELECT 1 FROM t_agent_download_token dt WHERE dt.fix_task_id = t.id)
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT ?
                """.formatted(beforeSql("t.created_at")), Long.class, cutoff, limit);

        long skippedFix = countLong("""
                SELECT COUNT(*) FROM t_fix_task t
                WHERE t.status IN (2, 3, 4) AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type IN ('fix_task','vuln_fix') AND a.target_id = CAST(t.id AS TEXT))
                    OR EXISTS (SELECT 1 FROM t_agent_download_token dt WHERE dt.fix_task_id = t.id)
                  )
                """.formatted(beforeSql("t.created_at")), cutoff);

        List<String> scapIds = jdbc.queryForList("""
                SELECT t.id FROM t_scap_task t
                WHERE t.state IN ('complete', 'partial') AND %s
                  AND NOT EXISTS (SELECT 1 FROM t_scap_package sp WHERE sp.last_test_task = t.id)
                  AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'scap_task' AND a.target_id = t.id)
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT ?
                """.formatted(beforeSql("t.created_at")), String.class, cutoff, limit);

        long skippedScap = countLong("""
                SELECT COUNT(*) FROM t_scap_task t
                WHERE t.state IN ('complete', 'partial') AND %s
                  AND (
                    EXISTS (SELECT 1 FROM t_scap_package sp WHERE sp.last_test_task = t.id)
                    OR EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type = 'scap_task' AND a.target_id = t.id)
                  )
                """.formatted(beforeSql("t.created_at")), cutoff);

        long totalTasks = baselineIds.size() + scanIds.size() + virusIds.size() + fixIds.size() + scapIds.size();
        long skipped = skippedBaseline + skippedScan + skippedVirus + skippedFix + skippedScap;
        long estBytes = totalTasks * 2048L;
        if (dryRun || totalTasks == 0L) {
            return new DomainOutcome(0L, totalTasks, estBytes, skipped, null, null);
        }

        long deleted = 0L;
        if (!baselineIds.isEmpty()) {
            String ph = DatabaseDialect.placeholders(baselineIds.size());
            Object[] args = baselineIds.toArray();
            jdbc.update("DELETE FROM t_baseline_result WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_baseline_summary WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_baseline_task_expected WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_baseline_task_item WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_baseline_task_template WHERE task_id IN (" + ph + ")", args);
            deleted += jdbc.update("DELETE FROM t_baseline_task WHERE id IN (" + ph + ")", args);
        }
        if (!scanIds.isEmpty()) {
            String ph = DatabaseDialect.placeholders(scanIds.size());
            Object[] args = scanIds.toArray();
            jdbc.update("DELETE FROM t_scan_task_agent WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_vuln_finding WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_weakpwd_finding WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_port_finding WHERE task_id IN (" + ph + ")", args);
            deleted += jdbc.update("DELETE FROM t_scan_task WHERE id IN (" + ph + ")", args);
        }
        if (!virusIds.isEmpty()) {
            String ph = DatabaseDialect.placeholders(virusIds.size());
            Object[] args = virusIds.toArray();
            jdbc.update("DELETE FROM t_virus_task_agent WHERE task_id IN (" + ph + ")", args);
            jdbc.update("DELETE FROM t_virus_finding WHERE task_id IN (" + ph + ")", args);
            deleted += jdbc.update("DELETE FROM t_virus_scan_task WHERE id IN (" + ph + ")", args);
        }
        if (!fixIds.isEmpty()) {
            String ph = DatabaseDialect.placeholders(fixIds.size());
            Object[] args = fixIds.toArray();
            jdbc.update("DELETE FROM t_fix_record WHERE task_id IN (" + ph + ")", args);
            deleted += jdbc.update("DELETE FROM t_fix_task WHERE id IN (" + ph + ")", args);
        }
        if (!scapIds.isEmpty()) {
            String ph = DatabaseDialect.placeholders(scapIds.size());
            Object[] args = scapIds.toArray();
            jdbc.update("DELETE FROM t_scap_task_agent WHERE task_id IN (" + ph + ")", args);
            deleted += jdbc.update("DELETE FROM t_scap_task WHERE id IN (" + ph + ")", args);
        }
        return new DomainOutcome(0L, deleted, estBytes, skipped, null, null);
    }

    private DomainOutcome cleanReports(long nowMs, boolean dryRun) {
        jdbc.update("UPDATE t_report_gate SET revision = revision + 1 WHERE id = 1");
        List<Map<String, Object>> expired = jdbc.queryForList("""
                SELECT id, LENGTH(document) AS doc_bytes
                FROM t_report_snapshot
                WHERE expires_at <= ?
                ORDER BY expires_at ASC, id ASC
                LIMIT ?
                """, nowMs, props.getBatchDeleteSize());
        if (expired.isEmpty()) {
            return DomainOutcome.empty();
        }
        long bytes = expired.stream().mapToLong(r -> asLong(r.get("doc_bytes"))).sum();
        if (dryRun) {
            return new DomainOutcome(0L, expired.size(), bytes, 0L, null, null);
        }
        Object[] ids = expired.stream().map(r -> r.get("id")).toArray();
        int deleted = jdbc.update("DELETE FROM t_report_snapshot WHERE id IN ("
                + DatabaseDialect.placeholders(ids.length) + ")", ids);
        return new DomainOutcome(0L, deleted, bytes, 0L, null, null);
    }

    private DomainOutcome cleanEvidence(long nowMs, boolean dryRun) {
        EvidenceService.gate(jdbc);
        List<Map<String, Object>> expired = jdbc.queryForList("""
                SELECT id, COALESCE(size_bytes, 0) AS doc_bytes
                FROM t_evidence_request
                WHERE expires_at <= ?
                ORDER BY expires_at ASC, id ASC
                LIMIT ?
                """, nowMs, props.getBatchDeleteSize());
        if (expired.isEmpty()) {
            return DomainOutcome.empty();
        }
        long bytes = expired.stream().mapToLong(r -> asLong(r.get("doc_bytes"))).sum();
        if (dryRun) {
            return new DomainOutcome(0L, expired.size(), bytes, 0L, null, null);
        }
        Object[] ids = expired.stream().map(r -> r.get("id")).toArray();
        int deleted = jdbc.update("DELETE FROM t_evidence_request WHERE id IN ("
                + DatabaseDialect.placeholders(ids.length) + ")", ids);
        return new DomainOutcome(0L, deleted, bytes, 0L, null, null);
    }

    private DomainOutcome cleanArtifacts(Instant now, boolean dryRun) {
        long staleTempCutoffMs = now.minus(Duration.ofHours(24)).toEpochMilli();
        List<Path> staleTemps = findStaleTempFiles(staleTempCutoffMs);

        Set<String> activeUpgradeKeys = activeUpgradePackageKeys(now);
        List<Map<String, Object>> packages = jdbc.queryForList("""
                SELECT id, version, platform, package_key, size
                FROM t_agent_upgrade_package
                ORDER BY platform ASC, created_at DESC, id DESC
                """);

        Map<String, Integer> seenPerPlatform = new HashMap<>();
        List<Map<String, Object>> deletablePkgs = new ArrayList<>();
        long skippedReferenced = 0L;
        int keepCount = props.getRetainUpgradeVersionsPerPlatform();

        for (Map<String, Object> pkg : packages) {
            String platform = String.valueOf(pkg.get("platform"));
            int rank = seenPerPlatform.merge(platform, 1, Integer::sum);
            if (rank <= keepCount) {
                continue;
            }
            String pkgKey = String.valueOf(pkg.get("package_key"));
            if (activeUpgradeKeys.contains(pkgKey)) {
                skippedReferenced++;
                continue;
            }
            deletablePkgs.add(pkg);
        }

        long bytes = 0L;
        for (Path tmp : staleTemps) {
            try {
                bytes += Files.size(tmp);
            } catch (IOException ignored) {
            }
        }
        for (Map<String, Object> pkg : deletablePkgs) {
            bytes += asLong(pkg.get("size"));
        }

        long totalDeletable = staleTemps.size() + deletablePkgs.size();
        if (dryRun || totalDeletable == 0L) {
            return new DomainOutcome(0L, totalDeletable, bytes, skippedReferenced, null, null);
        }

        long deleted = 0L;
        for (Path tmp : staleTemps) {
            try {
                if (Files.deleteIfExists(tmp)) {
                    deleted++;
                }
            } catch (IOException failure) {
                throw new IllegalStateException("清理过期临时文件失败: " + tmp.getFileName(), failure);
            }
        }
        Path upgradeDir = Path.of(appProps.getUpgrade().getStorageDir());
        for (Map<String, Object> pkg : deletablePkgs) {
            long id = asLong(pkg.get("id"));
            String key = Path.of(String.valueOf(pkg.get("package_key"))).getFileName().toString();
            int rows = jdbc.update("DELETE FROM t_agent_upgrade_package WHERE id = ?", id);
            if (rows > 0) {
                deleted += rows;
                try {
                    Files.deleteIfExists(upgradeDir.resolve(key));
                } catch (IOException failure) {
                    throw new IllegalStateException("删除旧版本升级包文件失败: " + key, failure);
                }
            }
        }
        return new DomainOutcome(0L, deleted, bytes, skippedReferenced, null, null);
    }

    private Set<String> activeUpgradePackageKeys(Instant now) {
        Set<String> keys = new HashSet<>();
        Object nowTs = dialect.timestamp(now);
        List<String> tokenKeys = jdbc.queryForList("""
                SELECT DISTINCT resource_key
                FROM t_agent_download_token
                WHERE resource_type = 'agent-upgrade' AND %s
                """.formatted(afterOrEqualSql("expire_at")), String.class, nowTs);
        keys.addAll(tokenKeys);

        List<String> activeCmdPayloads = jdbc.queryForList("""
                SELECT CAST(payload AS TEXT) AS payload
                FROM t_command
                WHERE type = 'agent_upgrade' AND status IN (0, 1, 2, 3)
                """, String.class);
        for (String payload : activeCmdPayloads) {
            try {
                String b64 = JsonUtils.read(payload).path("command_b64").asText();
                if (!b64.isBlank()) {
                    Command cmd = Command.parseFrom(Base64.getDecoder().decode(b64));
                    if (cmd.hasAgentUpgrade()) {
                        String url = cmd.getAgentUpgrade().getDownloadUrl();
                        String key = extractQueryParam(url, "packageKey");
                        if (key != null && !key.isBlank()) {
                            keys.add(key);
                        }
                    }
                }
            } catch (Exception ignored) {
                // Conservatively ignore malformed payloads; active token table still protects live URLs.
            }
        }
        return keys;
    }

    private static String extractQueryParam(String url, String param) {
        if (url == null || url.isBlank()) return null;
        int q = url.indexOf('?');
        if (q < 0) return null;
        for (String pair : url.substring(q + 1).split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(param)) {
                return java.net.URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private List<Path> findStaleTempFiles(long cutoffMs) {
        List<Path> found = new ArrayList<>();
        List<Path> roots = List.of(
                Path.of(appProps.getUpgrade().getStorageDir()),
                Path.of(appProps.getPatch().getStorageDir()),
                Path.of(appProps.getSignature().getStorageDir()),
                Path.of(libraryProps.getWorkDir())
        );
        for (Path dir : roots) {
            if (!Files.isDirectory(dir)) {
                continue;
            }
            try (var stream = Files.list(dir)) {
                stream.filter(Files::isRegularFile).forEach(file -> {
                    String name = file.getFileName().toString();
                    boolean isTemp = (name.startsWith("upload-") && name.endsWith(".pkg")) || name.endsWith(".tmp");
                    if (isTemp) {
                        try {
                            if (Files.getLastModifiedTime(file).toMillis() <= cutoffMs) {
                                found.add(file);
                            }
                        } catch (IOException ignored) {
                        }
                    }
                });
            } catch (IOException ignored) {
            }
        }
        return found;
    }

    private record ArchiveResult(String path, String sha256) {}

    private ArchiveResult writeArchive(String domain, String runId, Instant now, List<Map<String, Object>> rows) {
        Path base = Path.of(props.getArchiveDir()).resolve(domain);
        String name = now.toEpochMilli() + "-" + runId + ".ndjson.gz";
        Path target = base.resolve(name);
        Path tmp = base.resolve("." + name + ".part");
        try {
            Files.createDirectories(base);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (var out = Files.newOutputStream(tmp);
                 var digestOut = new DigestOutputStream(out, md);
                 var gzip = new GZIPOutputStream(digestOut);
                 var writer = new BufferedWriter(new OutputStreamWriter(gzip, StandardCharsets.UTF_8))) {
                for (Map<String, Object> row : rows) {
                    writer.write(JsonUtils.write(row));
                    writer.newLine();
                }
            }
            String sha = HexFormat.of().formatHex(md.digest());
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ignored) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            Files.writeString(base.resolve(name + ".sha256"), sha + "  " + name + "\n", StandardCharsets.UTF_8);
            return new ArchiveResult(target.toString(), sha);
        } catch (Exception failure) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
            throw new IllegalStateException("归档写入失败（已中止清理，未删除业务数据）: " + failure.getMessage(), failure);
        }
    }

    private Map<String, Object> domainSnapshot(String domain, Instant now, long nowMs, Map<String, Object> lastRun) {
        int retentionDays;
        boolean archiveEnabled;
        long rowCount = 0L;
        long expiredRowsPending = 0L;
        long storedBytes = 0L;
        Long quotaRows = null;
        Long quotaBytes = null;

        switch (domain) {
            case "audit_logs" -> {
                retentionDays = props.getAuditRetentionDays();
                archiveEnabled = props.isAuditArchiveBeforeDelete();
                Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(retentionDays)));
                rowCount = countLong("SELECT COUNT(*) FROM t_audit_log");
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_audit_log WHERE " + beforeSql("created_at"), cutoff);
                storedBytes = rowCount * 384L;
            }
            case "alerts" -> {
                retentionDays = props.getAlertRetentionDays();
                archiveEnabled = props.isAlertArchiveBeforeDelete();
                Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(retentionDays)));
                rowCount = countLong("SELECT COUNT(*) FROM t_alert");
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_alert WHERE status IN (2, 3) AND " + beforeSql("last_time"), cutoff);
                storedBytes = rowCount * 768L;
            }
            case "raw_logs" -> {
                retentionDays = props.getRawLogRetentionDays();
                archiveEnabled = props.isRawLogArchiveBeforeDelete();
                Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(retentionDays)));
                var state = jdbc.queryForList("SELECT retained_rows, retained_bytes FROM t_agent_log_state WHERE id = 1");
                if (!state.isEmpty()) {
                    rowCount = asLong(state.getFirst().get("retained_rows"));
                    storedBytes = asLong(state.getFirst().get("retained_bytes"));
                }
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_agent_log WHERE " + beforeSql("created_at"), cutoff);
                quotaRows = props.getRawLogMaxRows();
                quotaBytes = props.getRawLogMaxBytes();
            }
            case "commands" -> {
                retentionDays = props.getCommandRetentionDays();
                archiveEnabled = false;
                Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(retentionDays)));
                rowCount = countLong("SELECT COUNT(*) FROM t_command");
                expiredRowsPending = countLong("""
                        SELECT COUNT(*) FROM t_command c
                        WHERE c.status IN (4, 5, 6) AND %s
                          AND NOT EXISTS (SELECT 1 FROM t_fix_record r WHERE r.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_scan_task_agent s WHERE s.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_virus_task_agent v WHERE v.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_virus_action_evidence va WHERE va.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_scap_task_agent sc WHERE sc.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_windows_update_scan wu WHERE wu.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_evidence_request er WHERE er.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_agent_cert ac WHERE ac.command_id = c.cmd_id)
                          AND NOT EXISTS (SELECT 1 FROM t_audit_log al WHERE al.command_id = c.cmd_id)
                        """.formatted(beforeSql("c.created_at")), cutoff);
                storedBytes = rowCount * 512L;
            }
            case "tasks" -> {
                retentionDays = props.getTaskRetentionDays();
                archiveEnabled = false;
                Object cutoff = dialect.timestamp(now.minus(Duration.ofDays(retentionDays)));
                rowCount = countLong("SELECT COUNT(*) FROM t_baseline_task")
                        + countLong("SELECT COUNT(*) FROM t_scan_task")
                        + countLong("SELECT COUNT(*) FROM t_virus_scan_task")
                        + countLong("SELECT COUNT(*) FROM t_fix_task")
                        + countLong("SELECT COUNT(*) FROM t_scap_task");
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_baseline_task t WHERE t.status IN (2,3,4) AND " + beforeSql("t.created_at")
                        + " AND NOT EXISTS (SELECT 1 FROM t_baseline_package p WHERE p.test_task_id=t.id)"
                        + " AND NOT EXISTS (SELECT 1 FROM t_baseline_compliance_review r WHERE r.task_id=t.id)"
                        + " AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type='baseline_task' AND a.target_id=CAST(t.id AS TEXT))", cutoff)
                        + countLong("SELECT COUNT(*) FROM t_scan_task t WHERE t.status IN (2,3) AND " + beforeSql("t.created_at")
                        + " AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type='scan_task' AND a.target_id=CAST(t.id AS TEXT)) AND NOT " + SCAN_HAS_REPAIR, cutoff)
                        + countLong("SELECT COUNT(*) FROM t_virus_scan_task t WHERE t.status IN (2,3) AND " + beforeSql("t.created_at")
                        + " AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type='virus_task' AND a.target_id=CAST(t.id AS TEXT))", cutoff)
                        + countLong("SELECT COUNT(*) FROM t_fix_task t WHERE t.status IN (2,3,4) AND " + beforeSql("t.created_at")
                        + " AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type IN ('fix_task','vuln_fix') AND a.target_id=CAST(t.id AS TEXT))"
                        + " AND NOT EXISTS (SELECT 1 FROM t_agent_download_token dt WHERE dt.fix_task_id=t.id)", cutoff)
                        + countLong("SELECT COUNT(*) FROM t_scap_task t WHERE t.state IN ('complete','partial') AND " + beforeSql("t.created_at")
                        + " AND NOT EXISTS (SELECT 1 FROM t_scap_package sp WHERE sp.last_test_task=t.id)"
                        + " AND NOT EXISTS (SELECT 1 FROM t_audit_log a WHERE a.target_type='scap_task' AND a.target_id=t.id)", cutoff);
                storedBytes = rowCount * 2048L;
            }
            case "reports" -> {
                retentionDays = props.getReportRetentionDays();
                archiveEnabled = false;
                rowCount = countLong("SELECT COUNT(*) FROM t_report_snapshot");
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_report_snapshot WHERE expires_at <= ?", nowMs);
                storedBytes = countLong("SELECT COALESCE(SUM(LENGTH(document)), 0) FROM t_report_snapshot");
                quotaRows = (long) props.getReportMaxSnapshots();
            }
            case "evidence" -> {
                retentionDays = props.getEvidenceRetentionDays();
                archiveEnabled = false;
                rowCount = countLong("SELECT COUNT(*) FROM t_evidence_request");
                expiredRowsPending = countLong("SELECT COUNT(*) FROM t_evidence_request WHERE expires_at <= ?", nowMs);
                storedBytes = countLong("SELECT COALESCE(SUM(size_bytes), 0) FROM t_evidence_request");
                quotaRows = (long) props.getEvidenceMaxRequests();
                quotaBytes = props.getEvidenceMaxStoredBytes();
            }
            case "artifacts" -> {
                retentionDays = 1;
                archiveEnabled = false;
                rowCount = countLong("SELECT COUNT(*) FROM t_agent_upgrade_package");
                storedBytes = countLong("SELECT COALESCE(SUM(size), 0) FROM t_agent_upgrade_package")
                        + computeDirectoryBytes(Path.of(appProps.getPatch().getStorageDir()))
                        + computeDirectoryBytes(Path.of(appProps.getSignature().getStorageDir()));
                long staleTemps = findStaleTempFiles(now.minus(Duration.ofHours(24)).toEpochMilli()).size();
                Set<String> activeKeys = activeUpgradePackageKeys(now);
                List<Map<String, Object>> pkgs = jdbc.queryForList(
                        "SELECT platform, package_key FROM t_agent_upgrade_package ORDER BY platform ASC, created_at DESC, id DESC");
                Map<String, Integer> rankMap = new HashMap<>();
                long oldPkgs = 0L;
                for (Map<String, Object> pkg : pkgs) {
                    int rank = rankMap.merge(String.valueOf(pkg.get("platform")), 1, Integer::sum);
                    if (rank > props.getRetainUpgradeVersionsPerPlatform()
                            && !activeKeys.contains(String.valueOf(pkg.get("package_key")))) {
                        oldPkgs++;
                    }
                }
                expiredRowsPending = staleTemps + oldPkgs;
            }
            default -> throw new IllegalArgumentException("Unknown retention domain: " + domain);
        }

        int rowQuotaPct = (quotaRows != null && quotaRows > 0L)
                ? (int) Math.min(100L, Math.round((rowCount * 100.0) / quotaRows)) : 0;
        int byteQuotaPct = (quotaBytes != null && quotaBytes > 0L)
                ? (int) Math.min(100L, Math.round((storedBytes * 100.0) / quotaBytes)) : 0;
        int quotaPercent = Math.max(rowQuotaPct, byteQuotaPct);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("domain", domain);
        out.put("title", titleOf(domain));
        out.put("retentionDays", retentionDays);
        out.put("archiveBeforeDelete", archiveEnabled);
        out.put("rowCount", rowCount);
        out.put("expiredRowsPending", expiredRowsPending);
        out.put("storedBytes", storedBytes);
        out.put("quotaRows", quotaRows);
        out.put("quotaBytes", quotaBytes);
        out.put("quotaPercent", quotaPercent);
        out.put("lastRun", lastRun);
        return out;
    }

    private Map<String, Map<String, Object>> latestRunsByDomain() {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                SELECT id, domain, trigger_type, status, dry_run, archive_path, archive_sha256,
                       archived_rows, deleted_rows, reclaimed_bytes, skipped_referenced_rows,
                       error, started_at_ms, finished_at_ms
                FROM t_retention_run
                ORDER BY started_at_ms DESC, id DESC
                LIMIT 200
                """);
        Map<String, Map<String, Object>> byDomain = new HashMap<>();
        for (Map<String, Object> row : rows) {
            String domain = String.valueOf(row.get("domain"));
            byDomain.putIfAbsent(domain, row);
        }
        return byDomain;
    }

    private String beforeSql(String column) {
        return dialect.isSqlite()
                ? "julianday(" + column + ") < julianday(?)"
                : column + " < ?";
    }

    private String afterOrEqualSql(String column) {
        return dialect.isSqlite()
                ? "julianday(" + column + ") >= julianday(?)"
                : column + " >= ?";
    }

    private long countLong(String sql, Object... args) {
        Long val = jdbc.queryForObject(sql, Long.class, args);
        return val == null ? 0L : val;
    }

    private static long computeDirectoryBytes(Path dir) {
        if (!Files.exists(dir)) {
            return 0L;
        }
        try (var stream = Files.walk(dir, 4)) {
            return stream.filter(Files::isRegularFile).mapToLong(p -> {
                try {
                    return Files.size(p);
                } catch (IOException e) {
                    return 0L;
                }
            }).sum();
        } catch (IOException e) {
            return 0L;
        }
    }

    private static String sanitizeError(Throwable failure) {
        String msg = failure.getMessage();
        if (msg == null || msg.isBlank()) {
            msg = failure.getClass().getSimpleName();
        }
        msg = msg.replaceAll("[\\r\\n\\t]+", " ").trim();
        return msg.length() > 480 ? msg.substring(0, 480) : msg;
    }

    private static String titleOf(String domain) {
        return switch (domain) {
            case "audit_logs" -> "操作审计日志";
            case "alerts" -> "已处理安全告警";
            case "raw_logs" -> "集中原始日志";
            case "commands" -> "终态指令与令牌";
            case "tasks" -> "历史检测修复任务";
            case "reports" -> "合规运营报表快照";
            case "evidence" -> "集中取证包";
            case "artifacts" -> "升级包与临时物料";
            default -> domain;
        };
    }

    private static long asLong(Object val) {
        return val instanceof Number n ? n.longValue() : 0L;
    }

    private static int asInt(Object val) {
        return val instanceof Number n ? n.intValue() : 0;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object val) {
        return val instanceof Map<?, ?> m ? (Map<String, Object>) m : null;
    }
}
