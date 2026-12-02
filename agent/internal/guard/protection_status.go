package guard

import (
	"runtime"
	"sort"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
)

// EngineRuntimeReport captures actual runtime readiness, effective action,
// dependency status, and active rule coverage for one protection engine.
type EngineRuntimeReport struct {
	State         string   `json:"state"`
	Action        string   `json:"action"`
	Dependency    string   `json:"dependency"`
	Issue         string   `json:"issue"`
	EnabledRules  int      `json:"enabled_rules"`
	TotalRules    int      `json:"total_rules"`
	CoverageCount int      `json:"coverage_count"`
	ActiveRuleIDs []string `json:"active_rule_ids"`
}

// ProtectionStatusSnapshot is the bounded JSON payload reported via RptHeartbeat
// and diagnosticZIP so policy-save or host-flag state never substitutes for
// actual per-engine runtime readiness.
type ProtectionStatusSnapshot struct {
	ObservedAt    int64                          `json:"observed_at"`
	PolicyVersion string                         `json:"policy_version"`
	ApplyState    string                         `json:"apply_state"`
	ApplyVersion  string                         `json:"apply_version"`
	ApplyError    string                         `json:"apply_error"`
	ApplyAt       int64                          `json:"apply_at"`
	Engines       map[string]EngineRuntimeReport `json:"engines"`
}

// ProtectionStatus collects live per-engine runtime readiness and rule coverage.
func (g *Guard) ProtectionStatus() ProtectionStatusSnapshot {
	g.mu.Lock()
	cfg := *g.cfg
	procRules := append([]config.ProcessRule(nil), g.processRules...)
	deployedDecoys := g.deployedDecoys
	g.mu.Unlock()
	cfg.Normalize()

	procStats := g.ProcessMonitorStats()
	fileSnap := g.files.snapshot()
	loginSnap := g.login.snapshot()
	writerReady := false
	if runtime.GOOS == "windows" && g.fileTrace != nil {
		writerReady = g.fileTrace.Status().Status == "ready"
	}

	return ProtectionStatusSnapshot{
		ObservedAt: time.Now().UnixMilli(),
		ApplyState: "default",
		Engines: map[string]EngineRuntimeReport{
			"process":     buildProcessReport(procRules, procStats),
			"file_tamper": buildFileTamperReport(fileSnap),
			"login":       buildLoginReport(loginSnap),
			"decoy":       buildDecoyReport(cfg, deployedDecoys, writerReady),
		},
	}
}

func buildProcessReport(rules []config.ProcessRule, stats ProcessMonitorStats) EngineRuntimeReport {
	activeIDs := make([]string, 0, len(rules))
	hasKill := false
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.ID != "" {
			activeIDs = append(activeIDs, rule.ID)
		}
		if hasAction(rule.Actions, "kill") {
			hasKill = true
		}
	}
	sort.Strings(activeIDs)
	if len(activeIDs) > 64 {
		activeIDs = activeIDs[:64]
	}
	dep := stats.Backend
	if dep == "" {
		dep = "polling_only"
	}
	rep := EngineRuntimeReport{
		Dependency:    dep,
		EnabledRules:  len(activeIDs),
		TotalRules:    len(rules),
		CoverageCount: len(activeIDs),
		ActiveRuleIDs: activeIDs,
	}
	if len(activeIDs) == 0 {
		rep.State = "disabled"
		rep.Action = "none"
		rep.Issue = "no_enabled_rules"
		return rep
	}
	if hasKill {
		rep.Action = "kill"
	} else {
		rep.Action = "alert_only"
	}
	switch stats.State {
	case "event_active":
		rep.State = "ready"
	case "degraded":
		rep.State = "degraded"
		rep.Issue = "events_dropped"
	default:
		rep.State = "degraded"
		rep.Issue = "fallback_polling"
	}
	return rep
}

func buildFileTamperReport(snap fileMonitorSnapshot) EngineRuntimeReport {
	activeIDs := snap.ActiveRuleIDs
	if activeIDs == nil {
		activeIDs = []string{}
	}
	rep := EngineRuntimeReport{
		Dependency:    "file_monitor",
		EnabledRules:  snap.EnabledRules,
		TotalRules:    snap.TotalRules,
		CoverageCount: snap.WatchedFiles,
		ActiveRuleIDs: activeIDs,
	}
	if runtime.GOOS != "linux" && snap.TotalRules == 0 {
		rep.State = "unsupported"
		rep.Action = "none"
		rep.Dependency = "unsupported_os"
		rep.Issue = "unsupported_os"
		return rep
	}
	if snap.EnabledRules == 0 {
		rep.State = "disabled"
		rep.Action = "none"
		rep.Issue = "no_enabled_rules"
		return rep
	}
	if snap.WatchedFiles == 0 {
		rep.State = "unavailable"
		rep.Action = "none"
		rep.Issue = "no_watched_files"
		return rep
	}
	rep.State = "ready"
	if snap.RestoreAction {
		rep.Action = "restore"
	} else {
		rep.Action = "alert_only"
	}
	return rep
}

func buildLoginReport(snap loginMonitorSnapshot) EngineRuntimeReport {
	activeIDs := snap.ActiveRuleIDs
	if activeIDs == nil {
		activeIDs = []string{}
	}
	rep := EngineRuntimeReport{
		Dependency:    "linux_auth_log",
		EnabledRules:  snap.EnabledRules,
		TotalRules:    snap.TotalRules,
		CoverageCount: snap.EnabledRules,
		ActiveRuleIDs: activeIDs,
	}
	if runtime.GOOS != "linux" {
		rep.State = "unsupported"
		rep.Action = "none"
		rep.Dependency = "unsupported_os"
		rep.Issue = "unsupported_os"
		return rep
	}
	if snap.EnabledRules == 0 {
		rep.State = "disabled"
		rep.Action = "none"
		rep.Issue = "no_enabled_rules"
		return rep
	}
	if snap.BlockAction {
		rep.Action = "block_ip"
	} else {
		rep.Action = "alert_only"
	}
	if snap.NeedsReset {
		rep.State = "degraded"
		rep.Issue = "firewall_reset_pending"
	} else {
		rep.State = "ready"
	}
	return rep
}

func buildDecoyReport(cfg config.DecoyConfig, deployedDecoys int, writerReady bool) EngineRuntimeReport {
	enabled := cfg.Enabled == nil || *cfg.Enabled
	activeIDs := []string{}
	totalRules := 2
	if !enabled {
		return EngineRuntimeReport{
			State:         "disabled",
			Action:        "none",
			Dependency:    "decoy_files",
			Issue:         "decoy_disabled",
			EnabledRules:  0,
			TotalRules:    totalRules,
			CoverageCount: 0,
			ActiveRuleIDs: activeIDs,
		}
	}
	activeIDs = append(activeIDs, ruleDecoyID)
	if cfg.RateThreshold > 0 {
		activeIDs = append(activeIDs, ruleRateID)
	}
	if deployedDecoys <= 0 {
		return EngineRuntimeReport{
			State:         "unavailable",
			Action:        "none",
			Dependency:    "decoy_files",
			Issue:         "no_decoys_deployed",
			EnabledRules:  len(activeIDs),
			TotalRules:    totalRules,
			CoverageCount: 0,
			ActiveRuleIDs: activeIDs,
		}
	}
	rep := EngineRuntimeReport{
		EnabledRules:  len(activeIDs),
		TotalRules:    totalRules,
		CoverageCount: deployedDecoys,
		ActiveRuleIDs: activeIDs,
	}
	if cfg.Response == "alert_only" {
		rep.State = "ready"
		rep.Action = "alert_only"
		rep.Dependency = "decoy_files"
		return rep
	}
	if runtime.GOOS != "windows" {
		rep.State = "degraded"
		rep.Dependency = "linux_writer_unavailable"
		rep.Issue = "writer_evidence_unavailable"
		if cfg.Response == "kill_and_isolate" {
			rep.Action = "isolate_only"
		} else {
			rep.Action = "alert_only"
		}
		return rep
	}
	if !writerReady {
		rep.State = "degraded"
		rep.Dependency = "windows_etw_unavailable"
		rep.Issue = "writer_evidence_unavailable"
		if cfg.Response == "kill_and_isolate" {
			rep.Action = "isolate_only"
		} else {
			rep.Action = "alert_only"
		}
		return rep
	}
	rep.State = "ready"
	rep.Action = cfg.Response
	rep.Dependency = "windows_etw"
	return rep
}
