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
	State         string            `json:"state"`
	Action        string            `json:"action"`
	Dependency    string            `json:"dependency"`
	Issue         string            `json:"issue"`
	EnabledRules  int               `json:"enabled_rules"`
	TotalRules    int               `json:"total_rules"`
	CoverageCount int               `json:"coverage_count"`
	ActiveRuleIDs []string          `json:"active_rule_ids"`
	RuleActions   map[string]string `json:"rule_actions,omitempty"`
	RuleStates    map[string]string `json:"rule_states,omitempty"`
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
	} else if runtime.GOOS == "linux" && g.linuxTrace != nil {
		writerReady = g.linuxTrace.Status().Status == "ready"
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
	allActions := map[string]string{}
	hasKill := false
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		ruleAction := "alert_only"
		if hasAction(rule.Actions, "kill") {
			hasKill = true
			ruleAction = "kill"
		}
		if rule.ID != "" {
			activeIDs = append(activeIDs, rule.ID)
			allActions[rule.ID] = ruleAction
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
	ruleActions := make(map[string]string, len(activeIDs))
	for _, id := range activeIDs {
		ruleActions[id] = allActions[id]
	}
	rep.RuleActions = ruleActions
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
	if len(snap.RuleActions) > 0 {
		rep.RuleActions = snap.RuleActions
	}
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
	if !snap.SourceReady && snap.SourceState != "degraded" {
		rep.State = "unavailable"
		rep.Action = "none"
		rep.CoverageCount = 0
		if snap.SourceIssue != "" {
			rep.Issue = snap.SourceIssue
		} else {
			rep.Issue = "auth_log_unavailable"
		}
		return rep
	}
	if len(snap.RuleActions) > 0 {
		rep.RuleActions = snap.RuleActions
	}
	if snap.BlockAction {
		rep.Action = "block_ip"
	} else {
		rep.Action = "alert_only"
	}
	if snap.SourceState == "degraded" {
		rep.State = "degraded"
		rep.Issue = snap.SourceIssue
	} else if snap.NeedsReset {
		rep.State = "degraded"
		rep.Issue = "firewall_reset_pending"
	} else {
		rep.State = "ready"
	}
	return rep
}

func evalRansomRule(resp string, available, writerReady bool, baseDep, unavailableIssue string) (state, action, dep, issue string) {
	if !available {
		return "unavailable", "none", baseDep, unavailableIssue
	}
	if resp == "alert_only" {
		return "ready", "alert_only", baseDep, ""
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		if resp == "kill_and_isolate" {
			return "degraded", "isolate_only", "writer_attribution_unsupported", "writer_evidence_unavailable"
		}
		return "degraded", "alert_only", "writer_attribution_unsupported", "writer_evidence_unavailable"
	}
	if !writerReady {
		unavailDep := "linux_writer_unavailable"
		if runtime.GOOS == "windows" {
			unavailDep = "windows_etw_unavailable"
		}
		if resp == "kill_and_isolate" {
			return "degraded", "isolate_only", unavailDep, "writer_evidence_unavailable"
		}
		return "degraded", "alert_only", unavailDep, "writer_evidence_unavailable"
	}
	readyDep := "linux_fanotify"
	if runtime.GOOS == "windows" {
		readyDep = "windows_etw"
	}
	return "ready", resp, readyDep, ""
}

func actionRank(action string) int {
	switch action {
	case "kill_and_isolate":
		return 4
	case "kill":
		return 3
	case "isolate_only":
		return 2
	case "alert_only":
		return 1
	default:
		return 0
	}
}

func buildDecoyReport(cfg config.DecoyConfig, deployedDecoys int, writerReady bool) EngineRuntimeReport {
	cfg.Normalize()
	decoyOn := cfg.DecoyEnabled()
	rateOn := cfg.BehaviorEnabled()
	activeIDs := []string{}
	totalRules := 2
	if !decoyOn && !rateOn {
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

	ruleStates := map[string]string{}
	ruleActions := map[string]string{}
	var dep, issue string
	anyDegraded := false
	bestAction := "none"

	if decoyOn {
		activeIDs = append(activeIDs, ruleDecoyID)
		st, act, d, iss := evalRansomRule(cfg.DecoyResponse(), deployedDecoys > 0, writerReady, "decoy_files", "no_decoys_deployed")
		ruleStates[ruleDecoyID] = st
		ruleActions[ruleDecoyID] = act
		dep, issue = d, iss
		if st == "degraded" {
			anyDegraded = true
		}
		if actionRank(act) > actionRank(bestAction) {
			bestAction = act
		}
	}
	if rateOn {
		activeIDs = append(activeIDs, ruleRateID)
		st, act, d, iss := evalRansomRule(cfg.BehaviorResponse(), true, writerReady, "behavior_monitor", "")
		ruleStates[ruleRateID] = st
		ruleActions[ruleRateID] = act
		if dep == "" || (st == "degraded" && !anyDegraded) {
			dep = d
		}
		if issue == "" && iss != "" {
			issue = iss
		}
		if st == "degraded" {
			anyDegraded = true
		}
		if actionRank(act) > actionRank(bestAction) {
			bestAction = act
		}
	}

	if decoyOn && deployedDecoys <= 0 {
		return EngineRuntimeReport{
			State:         "unavailable",
			Action:        "none",
			Dependency:    "decoy_files",
			Issue:         "no_decoys_deployed",
			EnabledRules:  len(activeIDs),
			TotalRules:    totalRules,
			CoverageCount: 0,
			ActiveRuleIDs: activeIDs,
			RuleActions:   ruleActions,
			RuleStates:    ruleStates,
		}
	}

	coverage := deployedDecoys
	if !decoyOn && rateOn {
		coverage = 1
	}
	state := "ready"
	if anyDegraded {
		state = "degraded"
	}
	return EngineRuntimeReport{
		State:         state,
		Action:        bestAction,
		Dependency:    dep,
		Issue:         issue,
		EnabledRules:  len(activeIDs),
		TotalRules:    totalRules,
		CoverageCount: coverage,
		ActiveRuleIDs: activeIDs,
		RuleActions:   ruleActions,
		RuleStates:    ruleStates,
	}
}
