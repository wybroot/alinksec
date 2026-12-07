package com.alinksec.service.ops;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 全平台数据保留生命周期、物理容量配额与安全归档清理配置（BKL-047）。
 */
@Component
@ConfigurationProperties(prefix = "alinksec.retention")
public class RetentionProperties {

    private boolean enabled = true;
    private long pollIntervalMs = 3_600_000L;
    private String archiveDir = "./data/archives";

    private int auditRetentionDays = 180;
    private boolean auditArchiveBeforeDelete = true;

    private int alertRetentionDays = 180;
    private boolean alertArchiveBeforeDelete = true;

    private int rawLogRetentionDays = 30;
    private long rawLogMaxRows = 200_000L;
    private long rawLogMaxBytes = 1L << 30;
    private boolean rawLogArchiveBeforeDelete = false;

    private int commandRetentionDays = 90;
    private int taskRetentionDays = 180;

    private int reportRetentionDays = 30;
    private int reportMaxSnapshots = 200;

    private int evidenceRetentionDays = 30;
    private int evidenceMaxRequests = 200;
    private long evidenceMaxStoredBytes = 64L << 20;

    private int retainUpgradeVersionsPerPlatform = 5;
    private int batchDeleteSize = 500;

    private int quotaWarnPercent = 80;
    private int quotaCritPercent = 95;
    private long lagWarnRows = 500L;
    private long lagCritRows = 5_000L;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public long getPollIntervalMs() { return clamp(pollIntervalMs, 60_000L, 604_800_000L); }
    public void setPollIntervalMs(long pollIntervalMs) { this.pollIntervalMs = clamp(pollIntervalMs, 60_000L, 604_800_000L); }

    public String getArchiveDir() { return archiveDir == null || archiveDir.isBlank() ? "./data/archives" : archiveDir; }
    public void setArchiveDir(String archiveDir) { this.archiveDir = archiveDir == null || archiveDir.isBlank() ? "./data/archives" : archiveDir; }

    public int getAuditRetentionDays() { return clamp(auditRetentionDays, 180, 3650); }
    public void setAuditRetentionDays(int auditRetentionDays) { this.auditRetentionDays = clamp(auditRetentionDays, 180, 3650); }

    public boolean isAuditArchiveBeforeDelete() { return auditArchiveBeforeDelete; }
    public void setAuditArchiveBeforeDelete(boolean auditArchiveBeforeDelete) { this.auditArchiveBeforeDelete = auditArchiveBeforeDelete; }

    public int getAlertRetentionDays() { return clamp(alertRetentionDays, 30, 3650); }
    public void setAlertRetentionDays(int alertRetentionDays) { this.alertRetentionDays = clamp(alertRetentionDays, 30, 3650); }

    public boolean isAlertArchiveBeforeDelete() { return alertArchiveBeforeDelete; }
    public void setAlertArchiveBeforeDelete(boolean alertArchiveBeforeDelete) { this.alertArchiveBeforeDelete = alertArchiveBeforeDelete; }

    public int getRawLogRetentionDays() { return clamp(rawLogRetentionDays, 7, 3650); }
    public void setRawLogRetentionDays(int rawLogRetentionDays) { this.rawLogRetentionDays = clamp(rawLogRetentionDays, 7, 3650); }

    public long getRawLogMaxRows() { return clamp(rawLogMaxRows, 1_000L, 50_000_000L); }
    public void setRawLogMaxRows(long rawLogMaxRows) { this.rawLogMaxRows = clamp(rawLogMaxRows, 1_000L, 50_000_000L); }

    public long getRawLogMaxBytes() { return clamp(rawLogMaxBytes, 1L << 20, 100L << 30); }
    public void setRawLogMaxBytes(long rawLogMaxBytes) { this.rawLogMaxBytes = clamp(rawLogMaxBytes, 1L << 20, 100L << 30); }

    public boolean isRawLogArchiveBeforeDelete() { return rawLogArchiveBeforeDelete; }
    public void setRawLogArchiveBeforeDelete(boolean rawLogArchiveBeforeDelete) { this.rawLogArchiveBeforeDelete = rawLogArchiveBeforeDelete; }

    public int getCommandRetentionDays() { return clamp(commandRetentionDays, 7, 3650); }
    public void setCommandRetentionDays(int commandRetentionDays) { this.commandRetentionDays = clamp(commandRetentionDays, 7, 3650); }

    public int getTaskRetentionDays() { return clamp(taskRetentionDays, 30, 3650); }
    public void setTaskRetentionDays(int taskRetentionDays) { this.taskRetentionDays = clamp(taskRetentionDays, 30, 3650); }

    public int getReportRetentionDays() { return clamp(reportRetentionDays, 7, 3650); }
    public void setReportRetentionDays(int reportRetentionDays) { this.reportRetentionDays = clamp(reportRetentionDays, 7, 3650); }

    public int getReportMaxSnapshots() { return clamp(reportMaxSnapshots, 10, 10_000); }
    public void setReportMaxSnapshots(int reportMaxSnapshots) { this.reportMaxSnapshots = clamp(reportMaxSnapshots, 10, 10_000); }

    public int getEvidenceRetentionDays() { return clamp(evidenceRetentionDays, 7, 3650); }
    public void setEvidenceRetentionDays(int evidenceRetentionDays) { this.evidenceRetentionDays = clamp(evidenceRetentionDays, 7, 3650); }

    public int getEvidenceMaxRequests() { return clamp(evidenceMaxRequests, 10, 10_000); }
    public void setEvidenceMaxRequests(int evidenceMaxRequests) { this.evidenceMaxRequests = clamp(evidenceMaxRequests, 10, 10_000); }

    public long getEvidenceMaxStoredBytes() { return clamp(evidenceMaxStoredBytes, 1L << 20, 10L << 30); }
    public void setEvidenceMaxStoredBytes(long evidenceMaxStoredBytes) { this.evidenceMaxStoredBytes = clamp(evidenceMaxStoredBytes, 1L << 20, 10L << 30); }

    public int getRetainUpgradeVersionsPerPlatform() { return clamp(retainUpgradeVersionsPerPlatform, 1, 50); }
    public void setRetainUpgradeVersionsPerPlatform(int retainUpgradeVersionsPerPlatform) { this.retainUpgradeVersionsPerPlatform = clamp(retainUpgradeVersionsPerPlatform, 1, 50); }

    public int getBatchDeleteSize() { return clamp(batchDeleteSize, 50, 5_000); }
    public void setBatchDeleteSize(int batchDeleteSize) { this.batchDeleteSize = clamp(batchDeleteSize, 50, 5_000); }

    public int getQuotaWarnPercent() { return clamp(quotaWarnPercent, 1, 99); }
    public void setQuotaWarnPercent(int quotaWarnPercent) { this.quotaWarnPercent = clamp(quotaWarnPercent, 1, 99); }

    public int getQuotaCritPercent() { return clamp(quotaCritPercent, Math.max(getQuotaWarnPercent(), 1), 100); }
    public void setQuotaCritPercent(int quotaCritPercent) { this.quotaCritPercent = clamp(quotaCritPercent, 1, 100); }

    public long getLagWarnRows() { return clamp(lagWarnRows, 1L, 1_000_000L); }
    public void setLagWarnRows(long lagWarnRows) { this.lagWarnRows = clamp(lagWarnRows, 1L, 1_000_000L); }

    public long getLagCritRows() { return clamp(lagCritRows, Math.max(getLagWarnRows(), 1L), 10_000_000L); }
    public void setLagCritRows(long lagCritRows) { this.lagCritRows = clamp(lagCritRows, 1L, 10_000_000L); }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static long clamp(long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }
}
