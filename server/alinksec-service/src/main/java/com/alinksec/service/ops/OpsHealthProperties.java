package com.alinksec.service.ops;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 平台运维健康巡检与告警阈值配置（BKL-048）。
 */
@Component
@ConfigurationProperties(prefix = "alinksec.ops-health")
public class OpsHealthProperties {

    private boolean enabled = true;
    private boolean autoAlertEnabled = true;
    private long pollIntervalMs = 60_000L;

    private long dbLatencyWarnMs = 500L;
    private long dbLatencyCritMs = 1_500L;

    private int diskWarnPercent = 85;
    private int diskCritPercent = 95;
    private long diskWarnMinFreeMb = 512L;
    private long diskCritMinFreeMb = 128L;

    private long commandBacklogWarn = 20L;
    private long commandBacklogCrit = 100L;
    private long commandStaleSeconds = 300L;

    private long notifyFailedWarn = 1L;
    private long notifyFailedCrit = 5L;

    private long clusterDeadCrit = 1L;
    private int clusterPendingWarnPercent = 50;
    private int clusterPendingCritPercent = 80;
    private long clusterPendingAgeWarnSec = 60L;
    private long clusterPendingAgeCritSec = 300L;

    private long engineUnavailableWarnCount = 1L;
    private int engineUnavailableCritPercent = 50;

    private String backupStatusFile = "";
    private long backupMaxAgeMinutes = 1500L;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public boolean isAutoAlertEnabled() { return autoAlertEnabled; }
    public void setAutoAlertEnabled(boolean autoAlertEnabled) { this.autoAlertEnabled = autoAlertEnabled; }
    public long getPollIntervalMs() { return pollIntervalMs; }
    public void setPollIntervalMs(long pollIntervalMs) { this.pollIntervalMs = pollIntervalMs; }
    public long getDbLatencyWarnMs() { return dbLatencyWarnMs; }
    public void setDbLatencyWarnMs(long dbLatencyWarnMs) { this.dbLatencyWarnMs = dbLatencyWarnMs; }
    public long getDbLatencyCritMs() { return dbLatencyCritMs; }
    public void setDbLatencyCritMs(long dbLatencyCritMs) { this.dbLatencyCritMs = dbLatencyCritMs; }
    public int getDiskWarnPercent() { return diskWarnPercent; }
    public void setDiskWarnPercent(int diskWarnPercent) { this.diskWarnPercent = diskWarnPercent; }
    public int getDiskCritPercent() { return diskCritPercent; }
    public void setDiskCritPercent(int diskCritPercent) { this.diskCritPercent = diskCritPercent; }
    public long getDiskWarnMinFreeMb() { return diskWarnMinFreeMb; }
    public void setDiskWarnMinFreeMb(long diskWarnMinFreeMb) { this.diskWarnMinFreeMb = diskWarnMinFreeMb; }
    public long getDiskCritMinFreeMb() { return diskCritMinFreeMb; }
    public void setDiskCritMinFreeMb(long diskCritMinFreeMb) { this.diskCritMinFreeMb = diskCritMinFreeMb; }
    public long getCommandBacklogWarn() { return commandBacklogWarn; }
    public void setCommandBacklogWarn(long commandBacklogWarn) { this.commandBacklogWarn = commandBacklogWarn; }
    public long getCommandBacklogCrit() { return commandBacklogCrit; }
    public void setCommandBacklogCrit(long commandBacklogCrit) { this.commandBacklogCrit = commandBacklogCrit; }
    public long getCommandStaleSeconds() { return commandStaleSeconds; }
    public void setCommandStaleSeconds(long commandStaleSeconds) { this.commandStaleSeconds = commandStaleSeconds; }
    public long getNotifyFailedWarn() { return notifyFailedWarn; }
    public void setNotifyFailedWarn(long notifyFailedWarn) { this.notifyFailedWarn = notifyFailedWarn; }
    public long getNotifyFailedCrit() { return notifyFailedCrit; }
    public void setNotifyFailedCrit(long notifyFailedCrit) { this.notifyFailedCrit = notifyFailedCrit; }
    public long getClusterDeadCrit() { return clusterDeadCrit; }
    public void setClusterDeadCrit(long clusterDeadCrit) { this.clusterDeadCrit = clusterDeadCrit; }
    public int getClusterPendingWarnPercent() { return clusterPendingWarnPercent; }
    public void setClusterPendingWarnPercent(int clusterPendingWarnPercent) { this.clusterPendingWarnPercent = clusterPendingWarnPercent; }
    public int getClusterPendingCritPercent() { return clusterPendingCritPercent; }
    public void setClusterPendingCritPercent(int clusterPendingCritPercent) { this.clusterPendingCritPercent = clusterPendingCritPercent; }
    public long getClusterPendingAgeWarnSec() { return clusterPendingAgeWarnSec; }
    public void setClusterPendingAgeWarnSec(long clusterPendingAgeWarnSec) { this.clusterPendingAgeWarnSec = clusterPendingAgeWarnSec; }
    public long getClusterPendingAgeCritSec() { return clusterPendingAgeCritSec; }
    public void setClusterPendingAgeCritSec(long clusterPendingAgeCritSec) { this.clusterPendingAgeCritSec = clusterPendingAgeCritSec; }
    public long getEngineUnavailableWarnCount() { return engineUnavailableWarnCount; }
    public void setEngineUnavailableWarnCount(long engineUnavailableWarnCount) { this.engineUnavailableWarnCount = engineUnavailableWarnCount; }
    public int getEngineUnavailableCritPercent() { return engineUnavailableCritPercent; }
    public void setEngineUnavailableCritPercent(int engineUnavailableCritPercent) { this.engineUnavailableCritPercent = engineUnavailableCritPercent; }
    public String getBackupStatusFile() { return backupStatusFile; }
    public void setBackupStatusFile(String backupStatusFile) { this.backupStatusFile = backupStatusFile; }
    public long getBackupMaxAgeMinutes() { return backupMaxAgeMinutes; }
    public void setBackupMaxAgeMinutes(long backupMaxAgeMinutes) { this.backupMaxAgeMinutes = backupMaxAgeMinutes; }
}
