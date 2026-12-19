package com.alinksec.service.ops;

import com.alinksec.common.util.JsonUtils;
import com.alinksec.proto.RptSecurityEvent;
import com.alinksec.proto.Severity;
import com.alinksec.service.alert.SecurityEventService;
import com.alinksec.service.audit.AuditService;
import com.alinksec.service.cluster.BusinessReadiness;
import com.alinksec.service.cluster.ClusterProperties;
import com.alinksec.service.cluster.ClusterRuntime;
import com.alinksec.service.command.CommandRepository;
import com.alinksec.service.command.CommandService;
import com.alinksec.service.config.AlinkSecProperties;
import com.alinksec.service.config.DatabaseDialect;
import com.alinksec.service.library.LibraryProperties;
import com.alinksec.service.baseline.ScapReadiness;
import com.alinksec.service.metrics.MetricsForwarder;
import com.alinksec.service.protect.EngineStatusService;
import com.alinksec.service.virus.ClamavService;
import com.alinksec.service.virus.YaraService;
import com.fasterxml.jackson.databind.JsonNode;
import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 平台运维健康巡检、自告警与 Prometheus 指标导出服务（BKL-048）。
 * 覆盖数据库可用性与连接池、磁盘空间、指令/通知/集群队列积压、关键审计写健康、防护引擎覆盖与宿主机备份状态。
 */
@Service
public class PlatformHealthService {

    private static final Logger log = LoggerFactory.getLogger(PlatformHealthService.class);
    private static final String PLATFORM_AGENT_ID = "platform";
    private static final String EVENT_TYPE = "platform_health";
    private static final Set<String> CORE_ENGINES = Set.of("process", "file_tamper", "login", "decoy");
    private static final long MAX_BACKUP_STATUS_BYTES = 64L * 1024L;

    @FunctionalInterface
    public interface DiskProbe {
        List<DiskStoreUsage> probe(List<Path> paths);
    }

    public record DiskStoreUsage(
            String path,
            String store,
            long totalBytes,
            long usableBytes,
            int usedPercent,
            long usableMb,
            String error
    ) {}

    private final OpsHealthProperties props;
    private final JdbcTemplate jdbc;
    private final DataSource dataSource;
    private final AlinkSecProperties appProps;
    private final LibraryProperties libraryProps;
    private final ClusterProperties clusterProps;
    private final ClusterRuntime clusterRuntime;
    private final BusinessReadiness businessReadiness;
    private final DatabaseDialect dialect;
    private final AuditService auditService;
    private final EngineStatusService engineStatusService;
    private final MetricsForwarder metricsForwarder;
    private final SecurityEventService securityEvents;
    private final DiskProbe diskProbe;
    private final Clock clock;
    private volatile CommandService commandService;
    private volatile DataRetentionService retentionService;
    private volatile LatencyTelemetryService latencyTelemetry;

    @Autowired
    public PlatformHealthService(
            OpsHealthProperties props,
            JdbcTemplate jdbc,
            DataSource dataSource,
            AlinkSecProperties appProps,
            LibraryProperties libraryProps,
            ClusterProperties clusterProps,
            ClusterRuntime clusterRuntime,
            BusinessReadiness businessReadiness,
            DatabaseDialect dialect,
            AuditService auditService,
            EngineStatusService engineStatusService,
            MetricsForwarder metricsForwarder,
            SecurityEventService securityEvents) {
        this(props, jdbc, dataSource, appProps, libraryProps, clusterProps, clusterRuntime,
                businessReadiness, dialect, auditService, engineStatusService, metricsForwarder,
                securityEvents, PlatformHealthService::defaultDiskProbe, Clock.systemUTC());
    }

    public PlatformHealthService(
            OpsHealthProperties props,
            JdbcTemplate jdbc,
            DataSource dataSource,
            AlinkSecProperties appProps,
            LibraryProperties libraryProps,
            ClusterProperties clusterProps,
            ClusterRuntime clusterRuntime,
            BusinessReadiness businessReadiness,
            DatabaseDialect dialect,
            AuditService auditService,
            EngineStatusService engineStatusService,
            MetricsForwarder metricsForwarder,
            SecurityEventService securityEvents,
            DiskProbe diskProbe,
            Clock clock) {
        this.props = props;
        this.jdbc = jdbc;
        this.dataSource = dataSource;
        this.appProps = appProps;
        this.libraryProps = libraryProps;
        this.clusterProps = clusterProps;
        this.clusterRuntime = clusterRuntime;
        this.businessReadiness = businessReadiness;
        this.dialect = dialect;
        this.auditService = auditService;
        this.engineStatusService = engineStatusService;
        this.metricsForwarder = metricsForwarder;
        this.securityEvents = securityEvents;
        this.diskProbe = diskProbe;
        this.clock = clock;
    }

    @Autowired(required = false)
    public void setCommandService(@org.springframework.context.annotation.Lazy CommandService commandService) {
        this.commandService = commandService;
    }

    @Autowired(required = false)
    public void setRetentionService(@org.springframework.context.annotation.Lazy DataRetentionService retentionService) {
        this.retentionService = retentionService;
    }

    @Autowired(required = false)
    public void setLatencyTelemetry(LatencyTelemetryService latencyTelemetry) {
        this.latencyTelemetry = latencyTelemetry;
    }

    public Map<String, Object> snapshot() {
        Map<String, Map<String, Object>> checks = new LinkedHashMap<>();
        checks.put("database", checkDatabase());
        checks.put("disk", checkDisk());
        checks.put("queue", checkQueue());
        checks.put("audit", checkAudit());
        checks.put("engines", checkEngines());
        checks.put("certificates", checkCertificates());
        checks.put("backup", checkBackup());
        checks.put("retention", checkRetention());

        String overall = "ok";
        for (Map<String, Object> check : checks.values()) {
            String status = String.valueOf(check.get("status"));
            if ("critical".equals(status)) {
                overall = "critical";
                break;
            }
            if ("degraded".equals(status)) {
                overall = "degraded";
            }
        }

        Map<String, Object> thresholds = new LinkedHashMap<>();
        thresholds.put("dbLatencyWarnMs", props.getDbLatencyWarnMs());
        thresholds.put("dbLatencyCritMs", props.getDbLatencyCritMs());
        thresholds.put("diskWarnPercent", props.getDiskWarnPercent());
        thresholds.put("diskCritPercent", props.getDiskCritPercent());
        thresholds.put("diskWarnMinFreeMb", props.getDiskWarnMinFreeMb());
        thresholds.put("diskCritMinFreeMb", props.getDiskCritMinFreeMb());
        thresholds.put("commandBacklogWarn", props.getCommandBacklogWarn());
        thresholds.put("commandBacklogCrit", props.getCommandBacklogCrit());
        thresholds.put("commandStaleSeconds", props.getCommandStaleSeconds());
        thresholds.put("notifyFailedWarn", props.getNotifyFailedWarn());
        thresholds.put("notifyFailedCrit", props.getNotifyFailedCrit());
        thresholds.put("clusterDeadCrit", props.getClusterDeadCrit());
        thresholds.put("clusterPendingWarnPercent", props.getClusterPendingWarnPercent());
        thresholds.put("clusterPendingCritPercent", props.getClusterPendingCritPercent());
        thresholds.put("engineUnavailableWarnCount", props.getEngineUnavailableWarnCount());
        thresholds.put("engineUnavailableCritPercent", props.getEngineUnavailableCritPercent());
        thresholds.put("backupMaxAgeMinutes", props.getBackupMaxAgeMinutes());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("checkedAt", clock.instant().toString());
        result.put("mode", clusterProps.isEnabled() ? "cluster" : "single");
        result.put("overall", overall);
        result.put("externalWatchdogRequired", true);
        result.put("checks", checks);
        result.put("optionalEngines", evaluateOptionalEngines());
        result.put("latencyTelemetry", latencyTelemetry != null ? latencyTelemetry.snapshot() : new LatencyTelemetryService(clock).snapshot());
        result.put("assetFreshness", evaluateAssetFreshness());
        result.put("agentRuntimeHealth", evaluateAgentRuntimeHealth());
        result.put("thresholds", thresholds);
        return result;
    }

    @Scheduled(fixedDelayString = "${alinksec.ops-health.poll-interval-ms:60000}", initialDelay = 60_000L)
    public void scheduledEvaluate() {
        if (!props.isEnabled() || !props.isAutoAlertEnabled()) {
            return;
        }
        try {
            evaluateAndNotify();
        } catch (RuntimeException failure) {
            log.warn("平台健康定时巡检失败: {}", failure.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> evaluateAndNotify() {
        Map<String, Object> snap = snapshot();
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        Map<String, Object> dbCheck = checks.get("database");
        if (dbCheck != null && "critical".equals(dbCheck.get("status"))) {
            log.warn("数据库不可用，无法写入平台自检告警；请依赖宿主机独立看门狗 deploy/health_watchdog.py 触发外部告警");
            return snap;
        }
        for (Map.Entry<String, Map<String, Object>> entry : checks.entrySet()) {
            String key = entry.getKey();
            Map<String, Object> check = entry.getValue();
            String status = String.valueOf(check.get("status"));
            String ruleId = "PLATFORM-HEALTH-" + key.toUpperCase(Locale.ROOT);
            if ("critical".equals(status) || "degraded".equals(status)) {
                emitHealthAlert(key, ruleId, status, check);
            } else if ("ok".equals(status)) {
                resolveOpenAlerts(ruleId);
            }
        }
        return snap;
    }

    @SuppressWarnings("unchecked")
    public String prometheusMetrics() {
        Map<String, Object> snap = snapshot();
        Map<String, Map<String, Object>> checks = (Map<String, Map<String, Object>>) snap.get("checks");
        StringBuilder sb = new StringBuilder();

        sb.append("# HELP alinksec_platform_health_overall Platform overall health (0=ok, 1=degraded, 2=critical)\n");
        sb.append("# TYPE alinksec_platform_health_overall gauge\n");
        sb.append("alinksec_platform_health_overall ").append(statusCode(String.valueOf(snap.get("overall")))).append('\n');

        sb.append("# HELP alinksec_platform_health_check_status Check status (0=ok, 1=degraded, 2=critical, -1=external)\n");
        sb.append("# TYPE alinksec_platform_health_check_status gauge\n");
        for (Map.Entry<String, Map<String, Object>> entry : checks.entrySet()) {
            sb.append("alinksec_platform_health_check_status{check=\"").append(entry.getKey()).append("\"} ")
                    .append(statusCode(String.valueOf(entry.getValue().get("status")))).append('\n');
        }

        Map<String, Object> db = checks.get("database");
        sb.append("# HELP alinksec_platform_db_latency_ms Database readiness probe latency in milliseconds\n");
        sb.append("# TYPE alinksec_platform_db_latency_ms gauge\n");
        sb.append("alinksec_platform_db_latency_ms ").append(asLong(db.get("latencyMs"))).append('\n');

        Map<String, Object> disk = checks.get("disk");
        sb.append("# HELP alinksec_platform_disk_max_used_percent Maximum storage filesystem used percent\n");
        sb.append("# TYPE alinksec_platform_disk_max_used_percent gauge\n");
        sb.append("alinksec_platform_disk_max_used_percent ").append(asLong(disk.get("maxUsedPercent"))).append('\n');
        sb.append("# HELP alinksec_platform_disk_min_usable_mb Minimum storage filesystem usable MiB\n");
        sb.append("# TYPE alinksec_platform_disk_min_usable_mb gauge\n");
        sb.append("alinksec_platform_disk_min_usable_mb ").append(asLong(disk.get("minUsableMb"))).append('\n');

        Map<String, Object> queue = checks.get("queue");
        sb.append("# HELP alinksec_platform_command_stale_total Stale pending/sent commands older than threshold\n");
        sb.append("# TYPE alinksec_platform_command_stale_total gauge\n");
        sb.append("alinksec_platform_command_stale_total ").append(asLong(queue.get("staleCommands"))).append('\n');
        sb.append("# HELP alinksec_platform_command_pending_ready Due pending commands ready for immediate dispatch\n");
        sb.append("# TYPE alinksec_platform_command_pending_ready gauge\n");
        sb.append("alinksec_platform_command_pending_ready ").append(asLong(queue.get("pendingReady"))).append('\n');
        sb.append("# HELP alinksec_platform_command_pending_scheduled Future wave batch commands scheduled for throttled dispatch\n");
        sb.append("# TYPE alinksec_platform_command_pending_scheduled gauge\n");
        sb.append("alinksec_platform_command_pending_scheduled ").append(asLong(queue.get("pendingScheduled"))).append('\n');
        sb.append("# HELP alinksec_platform_command_pending_critical Due critical commands awaiting dispatch\n");
        sb.append("# TYPE alinksec_platform_command_pending_critical gauge\n");
        sb.append("alinksec_platform_command_pending_critical ").append(asLong(queue.get("pendingCritical"))).append('\n');
        sb.append("# HELP alinksec_platform_command_active_batches Active multi-host dispatch batches\n");
        sb.append("# TYPE alinksec_platform_command_active_batches gauge\n");
        sb.append("alinksec_platform_command_active_batches ").append(asLong(queue.get("activeBatches"))).append('\n');
        sb.append("# HELP alinksec_platform_command_throttled_total Total bulk dispatches deferred by cross-host rate limiter\n");
        sb.append("# TYPE alinksec_platform_command_throttled_total counter\n");
        sb.append("alinksec_platform_command_throttled_total ").append(asLong(queue.get("throttledTotal"))).append('\n');
        sb.append("# HELP alinksec_platform_notify_exhausted_total Exhausted webhook notification deliveries\n");
        sb.append("# TYPE alinksec_platform_notify_exhausted_total gauge\n");
        sb.append("alinksec_platform_notify_exhausted_total ").append(asLong(queue.get("notifyExhausted"))).append('\n');
        sb.append("# HELP alinksec_platform_cluster_pending_reports Cluster ingress pending/retry reports\n");
        sb.append("# TYPE alinksec_platform_cluster_pending_reports gauge\n");
        sb.append("alinksec_platform_cluster_pending_reports ").append(asLong(queue.get("clusterPending"))).append('\n');
        sb.append("# HELP alinksec_platform_cluster_dead_reports Cluster ingress dead reports\n");
        sb.append("# TYPE alinksec_platform_cluster_dead_reports gauge\n");
        sb.append("alinksec_platform_cluster_dead_reports ").append(asLong(queue.get("clusterDead"))).append('\n');

        Map<String, Object> audit = checks.get("audit");
        sb.append("# HELP alinksec_platform_audit_write_failures_total Total audit write failures\n");
        sb.append("# TYPE alinksec_platform_audit_write_failures_total counter\n");
        sb.append("alinksec_platform_audit_write_failures_total ").append(asLong(audit.get("writeFailures"))).append('\n');
        sb.append("# HELP alinksec_platform_audit_critical_write_failures_total Critical audit write failures\n");
        sb.append("# TYPE alinksec_platform_audit_critical_write_failures_total counter\n");
        sb.append("alinksec_platform_audit_critical_write_failures_total ").append(asLong(audit.get("criticalWriteFailures"))).append('\n');

        Map<String, Object> engines = checks.get("engines");
        sb.append("# HELP alinksec_platform_engine_unavailable_hosts Max unavailable hosts across protection engines\n");
        sb.append("# TYPE alinksec_platform_engine_unavailable_hosts gauge\n");
        sb.append("alinksec_platform_engine_unavailable_hosts ").append(asLong(engines.get("unavailableHosts"))).append('\n');

        Map<String, Object> certs = checks.get("certificates");
        if (certs != null) {
            sb.append("# HELP alinksec_platform_agent_certs_expired Active agents with expired mTLS certificates\n");
            sb.append("# TYPE alinksec_platform_agent_certs_expired gauge\n");
            sb.append("alinksec_platform_agent_certs_expired ").append(asLong(certs.get("expired"))).append('\n');
            sb.append("# HELP alinksec_platform_agent_certs_expiring_7d Active agents with mTLS certificates expiring within 7 days\n");
            sb.append("# TYPE alinksec_platform_agent_certs_expiring_7d gauge\n");
            sb.append("alinksec_platform_agent_certs_expiring_7d ").append(asLong(certs.get("expiring7d"))).append('\n');
            sb.append("# HELP alinksec_platform_agent_certs_expiring_30d Active agents with mTLS certificates expiring within 30 days\n");
            sb.append("# TYPE alinksec_platform_agent_certs_expiring_30d gauge\n");
            sb.append("alinksec_platform_agent_certs_expiring_30d ").append(asLong(certs.get("expiring30d"))).append('\n');
            sb.append("# HELP alinksec_platform_agent_certs_pending_rotation Active agents with pending certificate rotations\n");
            sb.append("# TYPE alinksec_platform_agent_certs_pending_rotation gauge\n");
            sb.append("alinksec_platform_agent_certs_pending_rotation ").append(asLong(certs.get("pendingRotation"))).append('\n');
        }

        Map<String, Object> backup = checks.get("backup");
        sb.append("# HELP alinksec_platform_backup_age_minutes Last successful backup age in minutes (-1 if external/unknown)\n");
        sb.append("# TYPE alinksec_platform_backup_age_minutes gauge\n");
        sb.append("alinksec_platform_backup_age_minutes ").append(asLong(backup.get("ageMinutes"), -1L)).append('\n');

        Map<String, Object> retention = checks.get("retention");
        sb.append("# HELP alinksec_platform_retention_expired_backlog Expired records awaiting retention cleanup\n");
        sb.append("# TYPE alinksec_platform_retention_expired_backlog gauge\n");
        sb.append("alinksec_platform_retention_expired_backlog ").append(asLong(retention.get("expiredBacklog"))).append('\n');
        sb.append("# HELP alinksec_platform_retention_failures_total Retention domains whose latest run failed\n");
        sb.append("# TYPE alinksec_platform_retention_failures_total gauge\n");
        sb.append("alinksec_platform_retention_failures_total ").append(asLong(retention.get("failedDomains"))).append('\n');
        sb.append("# HELP alinksec_platform_retention_quota_max_percent Maximum retention domain quota utilization percent\n");
        sb.append("# TYPE alinksec_platform_retention_quota_max_percent gauge\n");
        sb.append("alinksec_platform_retention_quota_max_percent ").append(asLong(retention.get("maxQuotaPercent"))).append('\n');
        sb.append("# HELP alinksec_platform_retention_storage_bytes Total archived retention storage in bytes\n");
        sb.append("# TYPE alinksec_platform_retention_storage_bytes gauge\n");
        sb.append("alinksec_platform_retention_storage_bytes ").append(asLong(retention.get("archiveStorageBytes"))).append('\n');

        Object optionalRaw = snap.get("optionalEngines");
        if (optionalRaw instanceof List<?> optionalList) {
            sb.append("# HELP alinksec_platform_optional_engine_hosts Optional engine readiness host counts by engine and state\n");
            sb.append("# TYPE alinksec_platform_optional_engine_hosts gauge\n");
            for (Object item : optionalList) {
                if (!(item instanceof Map<?, ?> row)) continue;
                String eng = String.valueOf(row.get("engine"));
                for (String st : List.of("ready", "running", "disabled", "unavailable", "stale", "unsupported", "offline")) {
                    sb.append("alinksec_platform_optional_engine_hosts{engine=\"").append(eng)
                            .append("\",state=\"").append(st).append("\"} ")
                            .append(asLong(row.get(st))).append('\n');
                }
            }
        }

        Object latencyRaw = snap.get("latencyTelemetry");
        if (latencyRaw instanceof List<?> latencyList) {
            sb.append("# HELP alinksec_platform_latency_p50_ms Observed p50 end-to-end latency in milliseconds (-1 when insufficient samples)\n");
            sb.append("# TYPE alinksec_platform_latency_p50_ms gauge\n");
            sb.append("# HELP alinksec_platform_latency_p95_ms Observed p95 end-to-end latency in milliseconds (-1 when insufficient samples)\n");
            sb.append("# TYPE alinksec_platform_latency_p95_ms gauge\n");
            sb.append("# HELP alinksec_platform_latency_p99_ms Observed p99 end-to-end latency in milliseconds (-1 when insufficient samples)\n");
            sb.append("# TYPE alinksec_platform_latency_p99_ms gauge\n");
            sb.append("# HELP alinksec_platform_latency_samples Total accepted live latency samples\n");
            sb.append("# TYPE alinksec_platform_latency_samples counter\n");
            sb.append("# HELP alinksec_platform_latency_excluded_samples Total offline or clock-skewed samples excluded from live latency\n");
            sb.append("# TYPE alinksec_platform_latency_excluded_samples counter\n");
            for (Object item : latencyList) {
                if (!(item instanceof Map<?, ?> row)) continue;
                String key = String.valueOf(row.get("key"));
                sb.append("alinksec_platform_latency_p50_ms{metric=\"").append(key).append("\"} ")
                        .append(asLong(row.get("p50Ms"), -1L)).append('\n');
                sb.append("alinksec_platform_latency_p95_ms{metric=\"").append(key).append("\"} ")
                        .append(asLong(row.get("p95Ms"), -1L)).append('\n');
                sb.append("alinksec_platform_latency_p99_ms{metric=\"").append(key).append("\"} ")
                        .append(asLong(row.get("p99Ms"), -1L)).append('\n');
                sb.append("alinksec_platform_latency_samples{metric=\"").append(key).append("\"} ")
                        .append(asLong(row.get("sampleCount"))).append('\n');
                sb.append("alinksec_platform_latency_excluded_samples{metric=\"").append(key).append("\"} ")
                        .append(asLong(row.get("excludedSamples"))).append('\n');
            }
        }

        Object assetRaw = snap.get("assetFreshness");
        if (assetRaw instanceof List<?> assetList) {
            sb.append("# HELP alinksec_platform_asset_collection_hosts Online host asset collection counts by category and state\n");
            sb.append("# TYPE alinksec_platform_asset_collection_hosts gauge\n");
            for (Object item : assetList) {
                if (!(item instanceof Map<?, ?> row)) continue;
                String cat = String.valueOf(row.get("category"));
                for (String st : List.of("complete", "partial", "failed", "stale", "unobserved")) {
                    sb.append("alinksec_platform_asset_collection_hosts{category=\"").append(cat)
                            .append("\",state=\"").append(st).append("\"} ")
                            .append(asLong(row.get(st))).append('\n');
                }
            }
        }

        Object runtimeRaw = snap.get("agentRuntimeHealth");
        if (runtimeRaw instanceof Map<?, ?> rt) {
            sb.append("# HELP alinksec_platform_agent_runtime_hosts Online agent runtime, queue, workdir and quarantine pressure host counts\n");
            sb.append("# TYPE alinksec_platform_agent_runtime_hosts gauge\n");
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"observed\"} ").append(asLong(rt.get("observedHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"backoff\"} ").append(asLong(rt.get("backoffHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"manual_paused\"} ").append(asLong(rt.get("manualPausedHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"queue_pressure\"} ").append(asLong(rt.get("queuePressureHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"workdir_pressure\"} ").append(asLong(rt.get("workdirPressureHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"quarantine_review\"} ").append(asLong(rt.get("quarantineReviewHosts"))).append('\n');
            sb.append("alinksec_platform_agent_runtime_hosts{state=\"quarantine_corrupt\"} ").append(asLong(rt.get("quarantineCorruptHosts"))).append('\n');
        }

        return sb.toString();
    }

    private void emitHealthAlert(String key, String ruleId, String status, Map<String, Object> check) {
        Severity severity = "critical".equals(status) ? Severity.SEV_CRITICAL : Severity.SEV_MEDIUM;
        if (severity == Severity.SEV_CRITICAL) {
            // Escalation supersedes any lower-severity open alert for the same check.
            jdbc.update("""
                    UPDATE t_alert
                    SET status = 2, handle_remark = '平台健康异常已升级为严重告警', handled_at = CURRENT_TIMESTAMP
                    WHERE agent_id = ? AND event_type = ? AND rule_id = ? AND status IN (0, 1) AND severity < ?
                    """, PLATFORM_AGENT_ID, EVENT_TYPE, ruleId, Severity.SEV_CRITICAL_VALUE);
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("check", key);
        detail.put("status", status);
        detail.put("reason", check.getOrDefault("reason", ""));
        detail.put("summary", check.getOrDefault("summary", ""));
        detail.put("runbook", check.getOrDefault("runbook", ""));
        detail.put("metrics", check);

        RptSecurityEvent event = RptSecurityEvent.newBuilder()
                .setRuleId(ruleId)
                .setRuleName(String.valueOf(check.getOrDefault("title", key)))
                .setType(EVENT_TYPE)
                .setSeverity(severity)
                .setActionTaken("alert_only")
                .setDetail(JsonUtils.write(detail))
                .build();
        securityEvents.onEvent(PLATFORM_AGENT_ID, event);
    }

    private void resolveOpenAlerts(String ruleId) {
        jdbc.update("""
                UPDATE t_alert
                SET status = 2, handle_remark = '平台健康检查已自动恢复', handled_at = CURRENT_TIMESTAMP
                WHERE agent_id = ? AND event_type = ? AND rule_id = ? AND status IN (0, 1)
                """, PLATFORM_AGENT_ID, EVENT_TYPE, ruleId);
    }

    private Map<String, Object> checkDatabase() {
        long startNs = System.nanoTime();
        boolean ready;
        String clusterIssue = "";
        try {
            ready = businessReadiness.ready();
            if (clusterProps.isEnabled() && !clusterRuntime.ready()) {
                ready = false;
                clusterIssue = String.valueOf(clusterRuntime.status().getOrDefault("issue", "cluster_unready"));
            }
        } catch (RuntimeException failure) {
            ready = false;
            clusterIssue = "database_probe_exception";
        }
        long latencyMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);

        int active = 0;
        int idle = 0;
        int total = 0;
        int waiting = 0;
        if (dataSource instanceof HikariDataSource hikari) {
            HikariPoolMXBean mxBean = hikari.getHikariPoolMXBean();
            if (mxBean != null) {
                active = mxBean.getActiveConnections();
                idle = mxBean.getIdleConnections();
                total = mxBean.getTotalConnections();
                waiting = mxBean.getThreadsAwaitingConnection();
            }
        }

        String status = "ok";
        String reason = "database_healthy";
        if (!ready) {
            status = "critical";
            reason = clusterIssue.isEmpty() ? "business_readiness_failed" : clusterIssue;
        } else if (latencyMs >= props.getDbLatencyCritMs() || waiting > 0) {
            status = "critical";
            reason = waiting > 0 ? "db_pool_threads_waiting" : "db_latency_critical";
        } else if (latencyMs >= props.getDbLatencyWarnMs()) {
            status = "degraded";
            reason = "db_latency_warn";
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "database");
        out.put("title", "数据库与连接池");
        out.put("status", status);
        out.put("reason", reason);
        out.put("ready", ready);
        out.put("latencyMs", latencyMs);
        out.put("poolActive", active);
        out.put("poolIdle", idle);
        out.put("poolTotal", total);
        out.put("poolWaiting", waiting);
        out.put("summary", "探针耗时 " + latencyMs + " ms，活跃连接 " + active + "/" + total + (waiting > 0 ? "，等待线程 " + waiting : ""));
        out.put("runbook", "检查 PostgreSQL/SQLite 进程、磁盘余量与连接池等待情况；若集群节点失联，检查 Redis/RabbitMQ 与共享存储。");
        return out;
    }

    private Map<String, Object> checkDisk() {
        List<Path> paths = new ArrayList<>();
        paths.add(Path.of(appProps.getServer().getCertDir()));
        paths.add(Path.of(appProps.getSignature().getStorageDir()));
        paths.add(Path.of(appProps.getPatch().getStorageDir()));
        paths.add(Path.of(appProps.getUpgrade().getStorageDir()));
        paths.add(Path.of(libraryProps.getWorkDir()));
        if (clusterProps.isEnabled() && !clusterProps.getSharedDir().isBlank()) {
            paths.add(Path.of(clusterProps.getSharedDir()));
        }

        List<DiskStoreUsage> stores = diskProbe.probe(paths);
        int maxUsedPercent = 0;
        long minUsableMb = Long.MAX_VALUE;
        String status = "ok";
        String reason = "disk_healthy";

        for (DiskStoreUsage store : stores) {
            if (store.error() != null && !store.error().isEmpty()) {
                status = "critical";
                reason = "disk_probe_error";
                continue;
            }
            maxUsedPercent = Math.max(maxUsedPercent, store.usedPercent());
            minUsableMb = Math.min(minUsableMb, store.usableMb());
            if (store.usedPercent() >= props.getDiskCritPercent() || store.usableMb() < props.getDiskCritMinFreeMb()) {
                status = "critical";
                reason = "disk_space_critical";
            } else if (!"critical".equals(status) && (store.usedPercent() >= props.getDiskWarnPercent()
                    || store.usableMb() < props.getDiskWarnMinFreeMb())) {
                status = "degraded";
                reason = "disk_space_warn";
            }
        }
        if (minUsableMb == Long.MAX_VALUE) {
            minUsableMb = 0L;
        }

        List<Map<String, Object>> storeMaps = new ArrayList<>(stores.size());
        for (DiskStoreUsage s : stores) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("path", s.path());
            m.put("store", s.store());
            m.put("usedPercent", s.usedPercent());
            m.put("usableMb", s.usableMb());
            if (s.error() != null && !s.error().isEmpty()) {
                m.put("error", s.error());
            }
            storeMaps.add(m);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "disk");
        out.put("title", "存储与磁盘容量");
        out.put("status", status);
        out.put("reason", reason);
        out.put("maxUsedPercent", maxUsedPercent);
        out.put("minUsableMb", minUsableMb);
        out.put("stores", storeMaps);
        out.put("summary", "最高使用率 " + maxUsedPercent + "%，最小可用 " + minUsableMb + " MiB");
        out.put("runbook", "清理过期升级包/临时文件或扩容数据卷；切勿直接删除未完成任务或有效证书材料。");
        return out;
    }

    private Map<String, Object> checkQueue() {
        long staleCommands = 0L;
        long pendingReady = 0L;
        long pendingScheduled = 0L;
        long pendingCritical = 0L;
        long activeBatches = 0L;
        long throttledTotal = commandService != null ? commandService.throttledTotal() : 0L;
        long notifyPending = 0L;
        long notifyExhausted = 0L;
        long clusterPending = 0L;
        long clusterDead = 0L;
        long clusterStoredBytes = 0L;
        long clusterOldestAgeSec = 0L;
        boolean dbQueryOk = true;

        try {
            long nowMs = clock.millis();
            long staleBeforeMs = nowMs - Duration.ofSeconds(props.getCommandStaleSeconds()).toMillis();
            Object staleBeforeTs = dialect.timestamp(Instant.ofEpochMilli(staleBeforeMs));
            Long stale = jdbc.queryForObject("""
                    SELECT COUNT(*) FROM t_command
                    WHERE (status = 0 AND not_before_ms <= ? AND ((not_before_ms > 0 AND not_before_ms < ?) OR (not_before_ms = 0 AND created_at < ?)))
                       OR (status = 1 AND created_at < ?)
                    """, Long.class, nowMs, staleBeforeMs, staleBeforeTs, staleBeforeTs);
            staleCommands = stale == null ? 0L : stale;

            Map<String, Object> dispatchRow = jdbc.queryForMap("""
                    SELECT
                      COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms <= ? THEN 1 ELSE 0 END), 0) AS pending_ready,
                      COALESCE(SUM(CASE WHEN status = 0 AND not_before_ms > ? THEN 1 ELSE 0 END), 0) AS pending_scheduled,
                      COALESCE(SUM(CASE WHEN status = 0 AND priority <= ? AND not_before_ms <= ? THEN 1 ELSE 0 END), 0) AS pending_critical,
                      COUNT(DISTINCT CASE WHEN status IN (0, 1, 2, 3) AND batch_id IS NOT NULL AND batch_id <> '' THEN batch_id END) AS active_batches
                    FROM t_command
                    WHERE status IN (0, 1, 2, 3)
                    """, nowMs, nowMs, CommandRepository.PRIORITY_CRITICAL, nowMs);
            pendingReady = asLong(dispatchRow.get("pending_ready"));
            pendingScheduled = asLong(dispatchRow.get("pending_scheduled"));
            pendingCritical = asLong(dispatchRow.get("pending_critical"));
            activeBatches = asLong(dispatchRow.get("active_batches"));

            Map<String, Object> notifyRow = jdbc.queryForMap("""
                    SELECT COALESCE(SUM(CASE WHEN attempts < 5 THEN 1 ELSE 0 END), 0) AS pending,
                           COALESCE(SUM(CASE WHEN attempts >= 5 THEN 1 ELSE 0 END), 0) AS exhausted
                    FROM t_alert_notify_delivery
                    WHERE delivered_at IS NULL AND alert_no NOT LIKE 'TEST-%'
                    """);
            notifyPending = asLong(notifyRow.get("pending"));
            notifyExhausted = asLong(notifyRow.get("exhausted"));

            if (clusterProps.isEnabled()) {
                Map<String, Object> ingressRow = jdbc.queryForMap("""
                        SELECT COALESCE(SUM(CASE WHEN state IN ('pending','retry') THEN 1 ELSE 0 END), 0) AS pending,
                               COALESCE(SUM(CASE WHEN state='dead' THEN 1 ELSE 0 END), 0) AS dead,
                               COALESCE(SUM(CASE WHEN state<>'applied' THEN size_bytes ELSE 0 END), 0) AS stored_bytes,
                               MIN(CASE WHEN state IN ('pending','retry') THEN created_at END) AS oldest_pending_at
                        FROM t_cluster_ingress
                        """);
                clusterPending = asLong(ingressRow.get("pending"));
                clusterDead = asLong(ingressRow.get("dead"));
                clusterStoredBytes = asLong(ingressRow.get("stored_bytes"));
                Object oldestObj = ingressRow.get("oldest_pending_at");
                if (oldestObj instanceof Number n && n.longValue() > 0L) {
                    long dbNow = ClusterRuntime.databaseTime(jdbc);
                    clusterOldestAgeSec = Math.max(0L, (dbNow - n.longValue()) / 1000L);
                }
            }
        } catch (RuntimeException failure) {
            dbQueryOk = false;
        }

        Map<String, Long> metricsStats = metricsForwarder != null
                ? metricsForwarder.statistics()
                : Map.of("records", 0L, "dropped", 0L, "failed", 0L);

        String status = "ok";
        String reason = "queues_healthy";
        if (!dbQueryOk) {
            status = "critical";
            reason = "queue_database_unavailable";
        } else if (staleCommands >= props.getCommandBacklogCrit()
                || notifyExhausted >= props.getNotifyFailedCrit()
                || (clusterProps.isEnabled() && (clusterDead >= props.getClusterDeadCrit()
                || clusterPending * 100L >= (long) clusterProps.getMaxPendingReports() * props.getClusterPendingCritPercent()
                || clusterOldestAgeSec >= props.getClusterPendingAgeCritSec()))) {
            status = "critical";
            if (clusterProps.isEnabled() && clusterDead >= props.getClusterDeadCrit()) {
                reason = "cluster_dead_reports_present";
            } else if (staleCommands >= props.getCommandBacklogCrit()) {
                reason = "command_backlog_critical";
            } else if (notifyExhausted >= props.getNotifyFailedCrit()) {
                reason = "notify_delivery_exhausted_critical";
            } else {
                reason = "cluster_ingress_backlog_critical";
            }
        } else if (staleCommands >= props.getCommandBacklogWarn()
                || notifyExhausted >= props.getNotifyFailedWarn()
                || (clusterProps.isEnabled() && (clusterPending * 100L >= (long) clusterProps.getMaxPendingReports() * props.getClusterPendingWarnPercent()
                || clusterOldestAgeSec >= props.getClusterPendingAgeWarnSec()))) {
            status = "degraded";
            if (notifyExhausted >= props.getNotifyFailedWarn()) {
                reason = "notify_delivery_exhausted_warn";
            } else if (staleCommands >= props.getCommandBacklogWarn()) {
                reason = "command_backlog_warn";
            } else {
                reason = "cluster_ingress_backlog_warn";
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "queue");
        out.put("title", "指令、通知与上报队列");
        out.put("status", status);
        out.put("reason", reason);
        out.put("staleCommands", staleCommands);
        out.put("pendingReady", pendingReady);
        out.put("pendingScheduled", pendingScheduled);
        out.put("pendingCritical", pendingCritical);
        out.put("activeBatches", activeBatches);
        out.put("throttledTotal", throttledTotal);
        out.put("notifyPending", notifyPending);
        out.put("notifyExhausted", notifyExhausted);
        out.put("clusterPending", clusterPending);
        out.put("clusterDead", clusterDead);
        out.put("clusterStoredBytes", clusterStoredBytes);
        out.put("clusterOldestPendingSec", clusterOldestAgeSec);
        out.put("metricsBuffered", metricsStats.getOrDefault("records", 0L));
        out.put("metricsDropped", metricsStats.getOrDefault("dropped", 0L));
        out.put("metricsFailed", metricsStats.getOrDefault("failed", 0L));
        out.put("summary", "滞留指令 " + staleCommands + "，待推 " + pendingReady + "/预约分批 " + pendingScheduled
                + "，通知失败耗尽 " + notifyExhausted
                + (clusterProps.isEnabled() ? "，集群待处理 " + clusterPending + "/失败 " + clusterDead : ""));
        out.put("runbook", "检查离线主机或 Webhook 目标连通性；集群模式下在“系统管理 -> 服务集群”核查失败报告并人工重试。");
        return out;
    }

    private Map<String, Object> checkAudit() {
        Map<String, Object> health = auditService.health();
        long writeFailures = asLong(health.get("writeFailures"));
        long criticalWriteFailures = asLong(health.get("criticalWriteFailures"));

        String status = "ok";
        String reason = "audit_healthy";
        if (criticalWriteFailures > 0L) {
            status = "critical";
            reason = "critical_audit_write_failure";
        } else if (writeFailures > 0L) {
            status = "degraded";
            reason = "audit_write_failure";
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "audit");
        out.put("title", "关键操作审计写健康");
        out.put("status", status);
        out.put("reason", reason);
        out.put("totalRecorded", asLong(health.get("totalRecorded")));
        out.put("criticalRecorded", asLong(health.get("criticalRecorded")));
        out.put("writeFailures", writeFailures);
        out.put("criticalWriteFailures", criticalWriteFailures);
        out.put("lastFailureAt", health.get("lastFailureAt"));
        out.put("lastFailureAction", health.get("lastFailureAction"));
        out.put("summary", "累计失败 " + writeFailures + "（关键操作失败 " + criticalWriteFailures + "）");
        out.put("runbook", "审计落库失败时关键操作会阻断拒绝；请立即检查数据库写入权限、磁盘余量与迁移状态。");
        return out;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> checkEngines() {
        long onlineHosts = 0L;
        List<Map<String, Object>> engines = List.of();
        try {
            Long online = jdbc.queryForObject("SELECT COUNT(*) FROM t_agent WHERE deleted = FALSE AND status = 1", Long.class);
            onlineHosts = online == null ? 0L : online;
            engines = engineStatusService.engines();
        } catch (RuntimeException failure) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "engines");
            out.put("title", "防护与扫描引擎运行态");
            out.put("status", "critical");
            out.put("reason", "engine_status_query_failed");
            out.put("onlineHosts", 0L);
            out.put("unavailableHosts", 0L);
            out.put("degradedHosts", 0L);
            out.put("summary", "读取引擎运行态失败");
            out.put("runbook", "检查数据库与 EngineStatusService 状态。");
            return out;
        }

        if (onlineHosts == 0L) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "engines");
            out.put("title", "防护与扫描引擎运行态");
            out.put("status", "ok");
            out.put("reason", "no_online_agents");
            out.put("onlineHosts", 0L);
            out.put("unavailableHosts", 0L);
            out.put("degradedHosts", 0L);
            out.put("summary", "当前无在线主机（不触发虚警）");
            out.put("runbook", "接入并激活主机后将按心跳实时上报评估各引擎就绪率。");
            return out;
        }

        long coreUnavailableMax = 0L;
        long totalUnavailableMax = 0L;
        long degradedMax = 0L;
        List<String> affected = new ArrayList<>();

        for (Map<String, Object> engine : engines) {
            String key = String.valueOf(engine.get("key"));
            Map<String, Long> counts = (Map<String, Long>) engine.getOrDefault("counts", Map.of());
            long unavailable = counts.getOrDefault("unavailable", 0L) + counts.getOrDefault("failed", 0L);
            long degraded = counts.getOrDefault("degraded", 0L);
            if (CORE_ENGINES.contains(key)) {
                coreUnavailableMax = Math.max(coreUnavailableMax, unavailable);
            }
            totalUnavailableMax = Math.max(totalUnavailableMax, unavailable);
            degradedMax = Math.max(degradedMax, degraded);
            if (unavailable > 0L || degraded > 0L) {
                affected.add(key + "(不可用=" + unavailable + ",降级=" + degraded + ")");
            }
        }

        int coreUnavailablePct = (int) Math.min(100L, Math.round(coreUnavailableMax * 100.0 / onlineHosts));
        String status = "ok";
        String reason = "engines_healthy";
        if (coreUnavailableMax > 0L && coreUnavailablePct >= props.getEngineUnavailableCritPercent()) {
            status = "critical";
            reason = "core_engines_unavailable_critical";
        } else if (totalUnavailableMax >= props.getEngineUnavailableWarnCount() || degradedMax > 0L) {
            status = "degraded";
            reason = totalUnavailableMax >= props.getEngineUnavailableWarnCount()
                    ? "engine_unavailable_warn"
                    : "engine_degraded_warn";
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "engines");
        out.put("title", "防护与扫描引擎运行态");
        out.put("status", status);
        out.put("reason", reason);
        out.put("onlineHosts", onlineHosts);
        out.put("unavailableHosts", totalUnavailableMax);
        out.put("degradedHosts", degradedMax);
        out.put("coreUnavailablePercent", coreUnavailablePct);
        out.put("affectedEngines", affected);
        out.put("summary", "在线主机 " + onlineHosts + "，不可用峰值 " + totalUnavailableMax + "，降级峰值 " + degradedMax);
        out.put("runbook", "前往“实时防护”与“病毒查杀/XCCDF”查看具体主机引擎依赖失败原因与策略应用状态。");
        return out;
    }

    private Map<String, Object> checkBackup() {
        String configured = props.getBackupStatusFile() == null ? "" : props.getBackupStatusFile().trim();
        if (configured.isEmpty()) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "backup");
            out.put("title", "整套备份与恢复点");
            out.put("status", "external");
            out.put("reason", "host_watchdog_managed");
            out.put("ageMinutes", -1L);
            out.put("summary", "未挂载宿主机备份状态文件；由宿主机独立看门狗 deploy/health_watchdog.py 巡检");
            out.put("runbook", "在 Linux Compose 宿主机启用 alinksec-backup.timer 与 alinksec-watchdog.timer（可选 --write-backup-status-file）。");
            return out;
        }

        Path path = Path.of(configured);
        try {
            if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(path) > MAX_BACKUP_STATUS_BYTES) {
                return backupFailure("backup_status_file_invalid", "备份状态文件不存在、为符号链接或超出大小限制", -1L, 0L, false);
            }
            JsonNode node = JsonUtils.read(Files.readString(path, StandardCharsets.UTF_8));
            if (!node.isObject()) {
                return backupFailure("backup_status_malformed", "备份状态文件 JSON 格式无效", -1L, 0L, false);
            }
            String reportedStatus = node.path("status").asText("unknown");
            long failures = node.path("failures").asLong(0L);
            boolean interruptedJournal = node.path("interruptedJournal").asBoolean(false);
            String lastSuccessAt = node.path("lastSuccessAt").asText("");
            long ageMinutes = -1L;
            if (!lastSuccessAt.isBlank()) {
                Instant last = Instant.parse(lastSuccessAt);
                ageMinutes = Math.max(0L, Duration.between(last, clock.instant()).toMinutes());
            }

            String status = "ok";
            String reason = "backup_healthy";
            if (interruptedJournal || failures > 0L || "critical".equalsIgnoreCase(reportedStatus)
                    || (ageMinutes >= 0L && ageMinutes > props.getBackupMaxAgeMinutes())
                    || (lastSuccessAt.isBlank() && !"ok".equalsIgnoreCase(reportedStatus))) {
                status = "critical";
                if (interruptedJournal) {
                    reason = "backup_interrupted_journal";
                } else if (failures > 0L) {
                    reason = "backup_consecutive_failures";
                } else if (ageMinutes > props.getBackupMaxAgeMinutes()) {
                    reason = "backup_stale";
                } else {
                    reason = "backup_status_critical";
                }
            } else if ("degraded".equalsIgnoreCase(reportedStatus)) {
                status = "degraded";
                reason = "backup_status_degraded";
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "backup");
            out.put("title", "整套备份与恢复点");
            out.put("status", status);
            out.put("reason", reason);
            out.put("failures", failures);
            out.put("interruptedJournal", interruptedJournal);
            out.put("lastSuccessAt", lastSuccessAt);
            out.put("ageMinutes", ageMinutes);
            out.put("summary", "最近成功 " + (ageMinutes >= 0L ? ageMinutes + " 分钟前" : "未知")
                    + "，连续失败 " + failures + (interruptedJournal ? "，存在未恢复维护日志" : ""));
            out.put("runbook", "检查 deploy/backup_schedule.py list 与 journalctl -u alinksec-backup.service；若存在中断维护日志先执行 operations.py recover --yes。");
            return out;
        } catch (Exception failure) {
            return backupFailure("backup_status_unreadable", "读取宿主机备份状态失败", -1L, 0L, false);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> checkRetention() {
        DataRetentionService svc = this.retentionService;
        if (svc == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "retention");
            out.put("title", "数据保留与归档清理");
            out.put("status", "ok");
            out.put("reason", "retention_service_not_configured");
            out.put("expiredBacklog", 0L);
            out.put("failedDomains", 0L);
            out.put("maxQuotaPercent", 0L);
            out.put("archiveStorageBytes", 0L);
            out.put("summary", "保留生命周期服务未注入");
            out.put("runbook", "检查 DataRetentionService 装配状态。");
            return out;
        }
        try {
            Map<String, Object> overview = svc.overview();
            long failedDomains = asLong(overview.get("failedDomains"));
            long expiredBacklog = asLong(overview.get("totalExpiredBacklog"));
            long maxQuota = asLong(overview.get("maxQuotaPercent"));
            long archiveBytes = asLong(overview.get("archiveStorageBytes"));
            Map<String, Object> thresholds = (Map<String, Object>) overview.get("thresholds");
            int quotaWarn = thresholds != null ? (int) asLong(thresholds.get("quotaWarnPercent"), 80L) : 80;
            int quotaCrit = thresholds != null ? (int) asLong(thresholds.get("quotaCritPercent"), 95L) : 95;
            long lagWarn = thresholds != null ? asLong(thresholds.get("lagWarnRows"), 500L) : 500L;
            long lagCrit = thresholds != null ? asLong(thresholds.get("lagCritRows"), 5000L) : 5000L;

            String status = "ok";
            String reason = "retention_healthy";
            if (failedDomains > 0L) {
                status = "critical";
                reason = "retention_cleanup_failed";
            } else if (maxQuota >= quotaCrit) {
                status = "critical";
                reason = "retention_quota_critical";
            } else if (expiredBacklog >= lagCrit) {
                status = "critical";
                reason = "retention_cleanup_lag_critical";
            } else if (maxQuota >= quotaWarn) {
                status = "degraded";
                reason = "retention_quota_warn";
            } else if (expiredBacklog >= lagWarn) {
                status = "degraded";
                reason = "retention_cleanup_lag_warn";
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "retention");
            out.put("title", "数据保留与归档清理");
            out.put("status", status);
            out.put("reason", reason);
            out.put("expiredBacklog", expiredBacklog);
            out.put("failedDomains", failedDomains);
            out.put("maxQuotaPercent", maxQuota);
            out.put("archiveStorageBytes", archiveBytes);
            out.put("summary", "待清理过期记录 " + expiredBacklog + "，最大配额占用 " + maxQuota + "%，失败域 " + failedDomains);
            out.put("runbook", "前往“系统管理 -> 平台健康 -> 数据保留与归档清理”检查归档目录可写性、执行试算或触发安全清理。");
            return out;
        } catch (RuntimeException failure) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("key", "retention");
            out.put("title", "数据保留与归档清理");
            out.put("status", "critical");
            out.put("reason", "retention_probe_error");
            out.put("expiredBacklog", 0L);
            out.put("failedDomains", 1L);
            out.put("maxQuotaPercent", 0L);
            out.put("archiveStorageBytes", 0L);
            out.put("summary", "读取数据保留状态失败");
            out.put("runbook", "检查数据库连接及 t_retention_run 表迁移状态。");
            return out;
        }
    }

    private static Map<String, Object> backupFailure(String reason, String summary, long ageMinutes,
                                                     long failures, boolean interruptedJournal) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "backup");
        out.put("title", "整套备份与恢复点");
        out.put("status", "critical");
        out.put("reason", reason);
        out.put("failures", failures);
        out.put("interruptedJournal", interruptedJournal);
        out.put("ageMinutes", ageMinutes);
        out.put("summary", summary);
        out.put("runbook", "检查宿主机 alinksec-watchdog 与备份状态文件挂载权限及路径。");
        return out;
    }

    public static List<DiskStoreUsage> defaultDiskProbe(List<Path> paths) {
        List<DiskStoreUsage> usages = new ArrayList<>();
        Set<String> seenStores = new LinkedHashSet<>();
        for (Path raw : paths) {
            if (raw == null) {
                continue;
            }
            Path normalized = raw.toAbsolutePath().normalize();
            Path existing = normalized;
            while (existing != null && !Files.exists(existing)) {
                existing = existing.getParent();
            }
            if (existing == null || !Files.exists(existing)) {
                usages.add(new DiskStoreUsage(normalized.toString(), "unknown", 0L, 0L, 100, 0L, "path_unavailable"));
                continue;
            }
            try {
                FileStore fs = Files.getFileStore(existing);
                String storeId = fs.name() + "|" + fs.type();
                if (!seenStores.add(storeId)) {
                    continue;
                }
                long total = fs.getTotalSpace();
                long usable = fs.getUsableSpace();
                long used = Math.max(0L, total - usable);
                int usedPercent = total <= 0L ? 100 : (int) Math.min(100L, Math.round(used * 100.0 / total));
                long usableMb = usable / (1024L * 1024L);
                usages.add(new DiskStoreUsage(existing.toString(), fs.name(), total, usable, usedPercent, usableMb, ""));
            } catch (IOException ioe) {
                usages.add(new DiskStoreUsage(normalized.toString(), "unknown", 0L, 0L, 100, 0L, "filestore_io_error"));
            }
        }
        return usages;
    }

    private List<Map<String, Object>> evaluateOptionalEngines() {
        long nowMs = clock.millis();
        List<Map<String, Object>> result = new ArrayList<>();
        result.add(summarizeOptionalEngine(
                "clamav",
                "ClamAV 病毒引擎",
                "t_clamav_status",
                "需独立部署并启用 clamd 守护进程与受控特征库；未就绪主机不提供 ClamAV 检出覆盖。",
                row -> ClamavService.state(row, nowMs)
        ));
        result.add(summarizeOptionalEngine(
                "yara",
                "原生 YARA 规则引擎",
                "t_yara_status",
                "需启用原生 libyara 构建与受审核规则集；未构建或未配置规则主机不宣称 YARA 覆盖。",
                row -> YaraService.state(row, nowMs)
        ));
        result.add(summarizeOptionalEngine(
                "scap",
                "SCAP 原生合规解释器",
                "t_scap_status",
                "需安装经哈希固定的批准 SCAP 运行时与适用内容包；未就绪主机不能参与 SCAP 核查。",
                row -> ScapReadiness.state(row, nowMs)
        ));
        return result;
    }

    private Map<String, Object> summarizeOptionalEngine(
            String engine,
            String title,
            String table,
            String deliveryBoundary,
            java.util.function.Function<Map<String, Object>, String> classifier) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engine", engine);
        out.put("title", title);
        out.put("defaultEnabled", false);
        out.put("deliveryBoundary", deliveryBoundary);
        long total = 0L, ready = 0L, running = 0L, disabled = 0L, unavailable = 0L, stale = 0L, unsupported = 0L, offline = 0L;
        try {
            List<Map<String, Object>> rows = jdbc.queryForList("""
                    SELECT a.agent_id, a.status, COALESCE(s.contract, 0) AS contract, s.coverage, s.observed_at
                    FROM t_agent a
                    LEFT JOIN %s s ON s.agent_id = a.agent_id
                    WHERE a.deleted = FALSE AND a.status <> 4
                    """.formatted(table));
            total = rows.size();
            for (Map<String, Object> row : rows) {
                String st = classifier.apply(row);
                switch (st) {
                    case "ready" -> ready++;
                    case "running" -> running++;
                    case "disabled" -> disabled++;
                    case "stale" -> stale++;
                    case "unsupported" -> unsupported++;
                    case "offline" -> offline++;
                    default -> unavailable++;
                }
            }
            out.put("queryError", "");
        } catch (RuntimeException ex) {
            out.put("queryError", "readiness_query_failed");
        }
        out.put("totalHosts", total);
        out.put("ready", ready);
        out.put("running", running);
        out.put("disabled", disabled);
        out.put("unavailable", unavailable);
        out.put("stale", stale);
        out.put("unsupported", unsupported);
        out.put("offline", offline);
        return out;
    }

    private Map<String, Object> checkCertificates() {
        long nowMs = clock.millis();
        long warn7dMs = nowMs + Duration.ofDays(7).toMillis();
        long warn30dMs = nowMs + Duration.ofDays(30).toMillis();
        long total = 0L, tracked = 0L, expired = 0L, expiring7d = 0L, expiring30d = 0L, pendingRotation = 0L, unknownExpiry = 0L;
        List<Map<String, Object>> affectedAgents = new ArrayList<>();
        String queryError = "";
        try {
            List<Map<String, Object>> rows = jdbc.queryForList("""
                    SELECT agent_id, hostname, ip, cert_expires_at, pending_cert_serial
                    FROM t_agent
                    WHERE deleted = FALSE AND status <> 4
                    ORDER BY CASE WHEN cert_expires_at IS NULL OR cert_expires_at <= 0 THEN 1 ELSE 0 END, cert_expires_at ASC, agent_id ASC
                    """);
            total = rows.size();
            for (Map<String, Object> row : rows) {
                long expiresAt = asLong(row.get("cert_expires_at"), 0L);
                String pending = row.get("pending_cert_serial") == null ? "" : String.valueOf(row.get("pending_cert_serial")).trim();
                boolean hasPending = !pending.isEmpty();
                if (hasPending) {
                    pendingRotation++;
                }
                String certState = "";
                if (expiresAt <= 0L) {
                    unknownExpiry++;
                } else {
                    tracked++;
                    if (expiresAt <= nowMs) {
                        expired++;
                        certState = "expired";
                    } else if (expiresAt <= warn7dMs) {
                        expiring7d++;
                        certState = "expiring_7d";
                    } else if (expiresAt <= warn30dMs) {
                        expiring30d++;
                        certState = "expiring_30d";
                    }
                }
                if (certState.isEmpty() && hasPending) {
                    certState = "pending_rotation";
                }
                if (!certState.isEmpty() && affectedAgents.size() < 10) {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("agentId", String.valueOf(row.get("agent_id")));
                    item.put("hostname", row.get("hostname") == null ? "" : String.valueOf(row.get("hostname")));
                    item.put("ip", row.get("ip") == null ? "" : String.valueOf(row.get("ip")));
                    item.put("state", certState);
                    item.put("expiresAt", expiresAt > 0L ? Instant.ofEpochMilli(expiresAt).toString() : "");
                    item.put("pendingRotation", hasPending);
                    affectedAgents.add(item);
                }
            }
        } catch (RuntimeException ex) {
            queryError = "certificate_query_failed";
        }
        String status = "ok";
        String reason = "agent_certs_healthy";
        if (!queryError.isEmpty()) {
            status = "degraded";
            reason = queryError;
        } else if (expired > 0 || expiring7d > 0) {
            status = "critical";
            reason = expired > 0 ? "agent_cert_expired" : "agent_cert_expiring_7d";
        } else if (expiring30d > 0) {
            status = "degraded";
            reason = "agent_cert_expiring_30d";
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("key", "certificates");
        out.put("title", "Agent 身份与证书到期");
        out.put("status", status);
        out.put("reason", reason);
        out.put("totalAgents", total);
        out.put("trackedExpiry", tracked);
        out.put("expired", expired);
        out.put("expiring7d", expiring7d);
        out.put("expiring30d", expiring30d);
        out.put("pendingRotation", pendingRotation);
        out.put("unknownExpiry", unknownExpiry);
        out.put("affectedAgents", affectedAgents);
        out.put("summary", "已到期 " + expired + " 台 · 7日内到期 " + expiring7d + " 台 · 30日内到期 " + expiring30d
                + " 台 · 轮换待激活 " + pendingRotation + " 台（已追踪 " + tracked + "/" + total + " 台）");
        out.put("runbook", "对即将到期或已过期 Agent 在主机详情触发在线换证（ROTATE_CERT）或颁发恢复注册码重新接入。");
        return out;
    }

    private List<Map<String, Object>> evaluateAssetFreshness() {
        long staleCutoffMs = clock.millis() - Duration.ofHours(24).toMillis();
        List<String> categories = List.of("software", "ports", "processes", "accounts", "containers", "disks");
        Map<String, String> titles = Map.of(
                "software", "软件包清单",
                "ports", "监听端口",
                "processes", "运行进程",
                "accounts", "系统账户",
                "containers", "容器清点",
                "disks", "磁盘分区"
        );
        long onlineHosts = 0L;
        Map<String, long[]> counts = new LinkedHashMap<>();
        for (String cat : categories) {
            // [0]=complete, [1]=partial, [2]=failed, [3]=stale
            counts.put(cat, new long[4]);
        }
        String queryError = "";
        try {
            Long online = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM t_agent WHERE deleted = FALSE AND status = 1", Long.class);
            onlineHosts = online == null ? 0L : online;
            List<Map<String, Object>> rows = jdbc.queryForList("""
                    SELECT s.category, s.status, s.succeeded_received_at
                    FROM t_asset_collection_state s
                    JOIN t_agent a ON a.agent_id = s.agent_id
                    WHERE a.deleted = FALSE AND a.status = 1
                    """);
            for (Map<String, Object> row : rows) {
                String cat = String.valueOf(row.get("category"));
                long[] c = counts.get(cat);
                if (c == null) continue;
                String st = String.valueOf(row.get("status"));
                long okTs = asLong(row.get("succeeded_received_at"), 0L);
                if ("complete".equals(st)) {
                    c[0]++;
                } else if ("partial".equals(st)) {
                    c[1]++;
                } else {
                    c[2]++;
                }
                if (okTs > 0L && okTs < staleCutoffMs) {
                    c[3]++;
                }
            }
        } catch (RuntimeException ex) {
            queryError = "asset_freshness_query_failed";
        }
        List<Map<String, Object>> result = new ArrayList<>(categories.size());
        for (String cat : categories) {
            long[] c = counts.get(cat);
            long observed = c[0] + c[1] + c[2];
            long unobserved = Math.max(0L, onlineHosts - observed);
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("category", cat);
            item.put("title", titles.getOrDefault(cat, cat));
            item.put("onlineHosts", onlineHosts);
            item.put("complete", c[0]);
            item.put("partial", c[1]);
            item.put("failed", c[2]);
            item.put("stale", c[3]);
            item.put("unobserved", unobserved);
            item.put("queryError", queryError);
            result.add(item);
        }
        return result;
    }

    private Map<String, Object> evaluateAgentRuntimeHealth() {
        long onlineHosts = 0L;
        long observedHosts = 0L;
        long backoffHosts = 0L;
        long manualPausedHosts = 0L;
        long queuePressureHosts = 0L;
        long workdirPressureHosts = 0L;
        long quarantineReviewHosts = 0L;
        long quarantineCorruptHosts = 0L;
        List<Map<String, Object>> criticalAffected = new ArrayList<>();
        List<Map<String, Object>> degradedAffected = new ArrayList<>();
        String queryError = "";
        try {
            List<Map<String, Object>> rows = jdbc.queryForList("""
                    SELECT a.agent_id, a.hostname, a.ip, CAST(al.detail AS TEXT) AS detail_json
                    FROM t_agent a
                    LEFT JOIN (
                        SELECT agent_id, MAX(id) AS max_id
                        FROM t_alert
                        WHERE event_type = 'self_defense' AND rule_id = 'agent-resources'
                        GROUP BY agent_id
                    ) latest ON latest.agent_id = a.agent_id
                    LEFT JOIN t_alert al ON al.id = latest.max_id
                    WHERE a.deleted = FALSE AND a.status = 1
                    ORDER BY a.agent_id ASC
                    """);
            onlineHosts = rows.size();
            for (Map<String, Object> row : rows) {
                Object raw = row.get("detail_json");
                if (raw == null || String.valueOf(raw).isBlank()) {
                    continue;
                }
                observedHosts++;
                try {
                    JsonNode node = JsonUtils.read(String.valueOf(raw));
                    if (node == null || !node.isObject()) {
                        continue;
                    }
                    List<String> issues = new ArrayList<>();
                    boolean isCritical = false;
                    if (node.path("factor").asInt(1) > 1) {
                        backoffHosts++;
                        issues.add("backoff");
                    }
                    if (node.path("manual_paused").asBoolean(false)) {
                        manualPausedHosts++;
                        issues.add("manual_paused");
                    }
                    JsonNode qs = node.get("queue_stats");
                    if (qs != null && qs.isObject()) {
                        long capRej = qs.path("capacityRejected").asLong(qs.path("capacity_rejected").asLong(0L));
                        long critEv = qs.path("criticalEvicted").asLong(qs.path("critical_evicted").asLong(0L));
                        long stdEv = qs.path("standardEvicted").asLong(qs.path("standard_evicted").asLong(0L));
                        if (capRej > 0L || critEv > 0L || stdEv > 0L) {
                            queuePressureHosts++;
                            issues.add("queue_pressure");
                            isCritical = true;
                        }
                    }
                    JsonNode wu = node.get("workdir_usage");
                    if (wu != null && wu.isObject()) {
                        long budRej = wu.path("budgetRejects").asLong(wu.path("budget_rejects").asLong(0L));
                        long freeBytes = wu.path("freeDiskBytes").asLong(wu.path("free_disk_bytes").asLong(0L));
                        if (budRej > 0L || (freeBytes > 0L && freeBytes < 134_217_728L)) {
                            workdirPressureHosts++;
                            issues.add("workdir_pressure");
                            isCritical = true;
                        }
                    }
                    JsonNode qr = node.get("quarantine_reconcile");
                    if (qr != null && qr.isObject()) {
                        if (qr.path("review_required").asInt(0) > 0) {
                            quarantineReviewHosts++;
                            issues.add("quarantine_review");
                        }
                        if (qr.path("corrupt_meta").asInt(0) > 0) {
                            quarantineCorruptHosts++;
                            issues.add("quarantine_corrupt");
                            isCritical = true;
                        }
                    }
                    if (!issues.isEmpty()) {
                        Map<String, Object> item = new LinkedHashMap<>();
                        item.put("agentId", String.valueOf(row.get("agent_id")));
                        item.put("hostname", row.get("hostname") == null ? "" : String.valueOf(row.get("hostname")));
                        item.put("ip", row.get("ip") == null ? "" : String.valueOf(row.get("ip")));
                        item.put("severity", isCritical ? "critical" : "degraded");
                        item.put("issues", issues);
                        if (isCritical && criticalAffected.size() < 10) {
                            criticalAffected.add(item);
                        } else if (!isCritical && degradedAffected.size() < 10) {
                            degradedAffected.add(item);
                        }
                    }
                } catch (RuntimeException ignored) {
                    // Ignore malformed historical agent-resources JSON.
                }
            }
        } catch (RuntimeException ex) {
            queryError = "agent_runtime_health_query_failed";
        }
        List<Map<String, Object>> affectedHosts = new ArrayList<>(10);
        for (Map<String, Object> item : criticalAffected) {
            if (affectedHosts.size() >= 10) break;
            affectedHosts.add(item);
        }
        for (Map<String, Object> item : degradedAffected) {
            if (affectedHosts.size() >= 10) break;
            affectedHosts.add(item);
        }
        String status = "ok";
        if (!queryError.isEmpty()) {
            status = "degraded";
        } else if (quarantineCorruptHosts > 0L || workdirPressureHosts > 0L || queuePressureHosts > 0L) {
            status = "critical";
        } else if (quarantineReviewHosts > 0L || backoffHosts > 0L || manualPausedHosts > 0L) {
            status = "degraded";
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("status", status);
        out.put("onlineHosts", onlineHosts);
        out.put("observedHosts", observedHosts);
        out.put("backoffHosts", backoffHosts);
        out.put("manualPausedHosts", manualPausedHosts);
        out.put("queuePressureHosts", queuePressureHosts);
        out.put("workdirPressureHosts", workdirPressureHosts);
        out.put("quarantineReviewHosts", quarantineReviewHosts);
        out.put("quarantineCorruptHosts", quarantineCorruptHosts);
        out.put("affectedHosts", affectedHosts);
        out.put("queryError", queryError);
        out.put("summary", "在线 " + onlineHosts + " 台（已上报运行态 " + observedHosts + " 台）· 队列压力 " + queuePressureHosts
                + " · 目录超限 " + workdirPressureHosts + " · 隔离待复核 " + quarantineReviewHosts
                + " · 元数据损坏 " + quarantineCorruptHosts + " · 退避 " + backoffHosts + " · 人工暂停 " + manualPausedHosts);
        return out;
    }

    private static int statusCode(String status) {
        return switch (status) {
            case "ok" -> 0;
            case "degraded" -> 1;
            case "critical" -> 2;
            case "external" -> -1;
            default -> 2;
        };
    }

    private static long asLong(Object value) {
        return asLong(value, 0L);
    }

    private static long asLong(Object value, long fallback) {
        return value instanceof Number n ? n.longValue() : fallback;
    }
}
