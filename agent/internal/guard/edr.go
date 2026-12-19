package guard

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/proctrace"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

const processScanInterval = 2 * time.Second

// ProcessMonitorStats reports bounded process event & polling telemetry for diagnostics.
type ProcessMonitorStats struct {
	Backend             string `json:"backend"`
	State               string `json:"state"`
	Reason              string `json:"reason"`
	EventsReceived      uint64 `json:"events_received"`
	EventsDropped       uint64 `json:"events_dropped"`
	QueueDropped        uint64 `json:"queue_dropped"`
	PollScans           uint64 `json:"poll_scans"`
	PollCatches         uint64 `json:"poll_catches"`
	EventCatches        uint64 `json:"event_catches"`
	ExitedBeforeInspect uint64 `json:"exited_before_inspect"`
	CapturesSucceeded   uint64 `json:"captures_succeeded"`
	CapturesFailed      uint64 `json:"captures_failed"`
	LastLatencyMs       int64  `json:"last_latency_ms"`
	MaxLatencyMs        int64  `json:"max_latency_ms"`
}

type compiledProcessRule struct {
	rule      config.ProcessRule
	exeRE     *regexp.Regexp
	cmdlineRE *regexp.Regexp
}

type processObservation struct {
	pid     int32
	created int64
	exe     string
	cmdline string
	user    string
}

func compileProcessRules(rules []config.ProcessRule) []compiledProcessRule {
	out := make([]compiledProcessRule, 0, len(rules))
	for _, rule := range rules {
		if !rule.Enabled || rule.ID == "" || (rule.Match.ExeRegex == "" && rule.Match.CmdlineRegex == "") {
			continue
		}
		var exeRE, cmdlineRE *regexp.Regexp
		var err error
		if rule.Match.ExeRegex != "" {
			if exeRE, err = regexp.Compile(rule.Match.ExeRegex); err != nil {
				continue
			}
		}
		if rule.Match.CmdlineRegex != "" {
			if cmdlineRE, err = regexp.Compile(rule.Match.CmdlineRegex); err != nil {
				continue
			}
		}
		out = append(out, compiledProcessRule{
			rule:      rule,
			exeRE:     exeRE,
			cmdlineRE: cmdlineRE,
		})
	}
	return out
}

func (g *Guard) ProcessMonitorStats() ProcessMonitorStats {
	var traceStatus proctrace.Status
	if g.procTrace != nil {
		traceStatus = g.procTrace.Status()
	} else {
		traceStatus = proctrace.Status{
			Backend: "polling_only",
			State:   "fallback_polling",
			Reason:  "unavailable",
		}
	}
	g.procMu.Lock()
	stats := g.procStats
	g.procMu.Unlock()
	stats.Backend = traceStatus.Backend
	stats.State = traceStatus.State
	stats.Reason = traceStatus.Reason
	stats.EventsReceived = traceStatus.EventsReceived
	stats.EventsDropped = traceStatus.EventsDropped
	stats.QueueDropped = traceStatus.QueueDropped
	return stats
}

func (g *Guard) seedProcessBaseline() {
	g.scanProcesses(false)
}

func (g *Guard) processLoop() {
	g.scanProcesses(true)
}

func (g *Guard) scanProcesses(evaluate bool) {
	if evaluate {
		g.procMu.Lock()
		g.procStats.PollScans++
		g.procMu.Unlock()
	}
	scanStartMs := time.Now().UnixMilli()
	procs, err := process.Processes()
	if err != nil {
		g.log.Debug("EDR 进程枚举失败", "err", err)
		return
	}
	current := make(map[int32]int64, len(procs))
	for _, proc := range procs {
		created, err := proc.CreateTime()
		if err != nil {
			continue
		}
		current[proc.Pid] = created
		g.mu.Lock()
		previous, seen := g.processSeen[proc.Pid]
		g.processSeen[proc.Pid] = created
		g.mu.Unlock()
		if !evaluate || (seen && previous == created) {
			continue
		}
		g.evaluateProcessWithSource(proc, created, "", "poll", 0)
	}
	g.mu.Lock()
	for pid, ts := range g.processSeen {
		if _, ok := current[pid]; !ok && ts < scanStartMs {
			delete(g.processSeen, pid)
		}
	}
	g.mu.Unlock()
}

func (g *Guard) handleProcessEvent(ev proctrace.Event) {
	if ev.PID <= 0 {
		return
	}
	latencyMs := time.Since(ev.Timestamp).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	g.procMu.Lock()
	g.procStats.LastLatencyMs = latencyMs
	if latencyMs > g.procStats.MaxLatencyMs {
		g.procStats.MaxLatencyMs = latencyMs
	}
	g.procMu.Unlock()

	proc, err := process.NewProcess(ev.PID)
	if err == nil {
		if created, cErr := proc.CreateTime(); cErr == nil {
			g.mu.Lock()
			previous, seen := g.processSeen[ev.PID]
			if seen && previous == created {
				g.mu.Unlock()
				return
			}
			g.processSeen[ev.PID] = created
			g.mu.Unlock()
			g.evaluateProcessWithSource(proc, created, ev.Image, ev.Source, latencyMs)
			return
		}
	}

	// Process exited before userspace inspection; preserve exited count and match
	// against kernel-provided image path if available.
	g.procMu.Lock()
	g.procStats.ExitedBeforeInspect++
	g.procMu.Unlock()
	if ev.Image == "" {
		return
	}
	obs := processObservation{pid: ev.PID, exe: ev.Image}
	g.evaluateExitedObservation(obs, ev.Source, latencyMs)
}

func (g *Guard) evaluateProcess(proc *process.Process, created int64) {
	g.evaluateProcessWithSource(proc, created, "", "poll", 0)
}

func (g *Guard) evaluateProcessWithSource(proc *process.Process, created int64, fallbackExe, source string, latencyMs int64) {
	obs := processObservation{pid: proc.Pid, created: created}
	obs.exe, _ = proc.Exe()
	if obs.exe == "" {
		obs.exe = fallbackExe
	}
	if args, err := proc.CmdlineSlice(); err == nil {
		obs.cmdline = strings.Join(args, " ")
	}
	obs.user, _ = proc.Username()

	g.mu.Lock()
	rules := append([]compiledProcessRule(nil), g.compiledProcRules...)
	g.mu.Unlock()

	var monStatus proctrace.Status
	if g.procTrace != nil {
		monStatus = g.procTrace.Status()
	}

	for _, cr := range rules {
		if !compiledRuleMatches(cr, obs) {
			continue
		}
		rule := cr.rule
		forensics := takeForensics(proc)
		detail := map[string]any{
			"process":     forensics,
			"process_key": fmt.Sprintf("%d:%d", obs.pid, obs.created),
			"match":       map[string]any{"exe": obs.exe, "cmdline": redactCommandLine(strings.Fields(obs.cmdline))},
			"detection": map[string]any{
				"source":          source,
				"latency_ms":      latencyMs,
				"monitor_backend": monStatus.Backend,
				"monitor_state":   monStatus.State,
				"monitor_reason":  monStatus.Reason,
			},
		}
		var evidenceKeys []string
		captured := false
		if hasAction(rule.Actions, "quarantine") {
			expectedSHA := ""
			if forensics != nil {
				expectedSHA = forensics.ExeSHA
			}
			capRes := g.captureProcessBinary(obs, expectedSHA)
			detail["binary_capture"] = capRes
			g.procMu.Lock()
			if capRes.Status == "captured" {
				g.procStats.CapturesSucceeded++
				captured = true
				if capRes.EvidenceKey != "" {
					evidenceKeys = append(evidenceKeys, capRes.EvidenceKey)
				}
			} else {
				g.procStats.CapturesFailed++
			}
			g.procMu.Unlock()
		}
		killed := hasAction(rule.Actions, "kill") && KillProcess(proc.Pid)
		action := "alert_only"
		switch {
		case killed && captured:
			action = "killed_and_captured"
		case killed:
			action = "killed"
		case captured:
			action = "captured"
		}
		g.recordCatch(source)
		payload, _ := json.Marshal(detail)
		event := &pb.RptSecurityEvent{
			RuleId:       rule.ID,
			RuleName:     rule.Name,
			Type:         "process",
			Severity:     processSeverity(rule.Severity),
			Detail:       string(payload),
			ActionTaken:  action,
			EventTs:      time.Now().UnixMilli(),
			EvidenceKeys: evidenceKeys,
		}
		g.log.Warn("EDR 进程规则命中", "rule", rule.ID, "pid", proc.Pid, "exe", obs.exe, "source", source, "latency_ms", latencyMs, "action", action)
		if g.report != nil {
			g.report(event)
		}
	}
}

func (g *Guard) evaluateExitedObservation(obs processObservation, source string, latencyMs int64) {
	g.mu.Lock()
	rules := append([]compiledProcessRule(nil), g.compiledProcRules...)
	g.mu.Unlock()

	var monStatus proctrace.Status
	if g.procTrace != nil {
		monStatus = g.procTrace.Status()
	}

	for _, cr := range rules {
		if !compiledRuleMatches(cr, obs) {
			continue
		}
		rule := cr.rule
		detail := map[string]any{
			"process_exited": true,
			"process_key":    fmt.Sprintf("%d:exited", obs.pid),
			"match":          map[string]any{"exe": obs.exe, "cmdline": ""},
			"detection": map[string]any{
				"source":          source,
				"latency_ms":      latencyMs,
				"monitor_backend": monStatus.Backend,
				"monitor_state":   monStatus.State,
				"monitor_reason":  monStatus.Reason,
			},
		}
		if hasAction(rule.Actions, "quarantine") {
			detail["binary_capture"] = ProcessSampleCapture{
				Status:         "failed",
				Mode:           "non_destructive_copy",
				ProcessKey:     fmt.Sprintf("%d:exited", obs.pid),
				ExePath:        obs.exe,
				Reason:         "process_exited",
				CapturedAtUnix: time.Now().UnixMilli(),
			}
			g.procMu.Lock()
			g.procStats.CapturesFailed++
			g.procMu.Unlock()
		}
		g.recordCatch(source)
		payload, _ := json.Marshal(detail)
		event := &pb.RptSecurityEvent{
			RuleId:      rule.ID,
			RuleName:    rule.Name,
			Type:        "process",
			Severity:    processSeverity(rule.Severity),
			Detail:      string(payload),
			ActionTaken: "alert_only",
			EventTs:     time.Now().UnixMilli(),
		}
		g.log.Warn("EDR 短命进程规则命中（检测前已退出）", "rule", rule.ID, "pid", obs.pid, "exe", obs.exe, "source", source, "latency_ms", latencyMs)
		if g.report != nil {
			g.report(event)
		}
	}
}

func (g *Guard) recordCatch(source string) {
	g.procMu.Lock()
	if source == "poll" {
		g.procStats.PollCatches++
	} else {
		g.procStats.EventCatches++
	}
	g.procMu.Unlock()
}

func compiledRuleMatches(cr compiledProcessRule, obs processObservation) bool {
	if !cr.rule.Enabled || cr.rule.ID == "" || (cr.exeRE == nil && cr.cmdlineRE == nil) {
		return false
	}
	for _, excluded := range cr.rule.Match.UserExclude {
		if strings.EqualFold(strings.TrimSpace(excluded), obs.user) {
			return false
		}
	}
	if cr.exeRE != nil && !cr.exeRE.MatchString(obs.exe) {
		return false
	}
	if cr.cmdlineRE != nil && !cr.cmdlineRE.MatchString(obs.cmdline) {
		return false
	}
	return true
}

func processRuleMatches(rule config.ProcessRule, obs processObservation) bool {
	if !rule.Enabled || rule.ID == "" || (rule.Match.ExeRegex == "" && rule.Match.CmdlineRegex == "") {
		return false
	}
	for _, excluded := range rule.Match.UserExclude {
		if strings.EqualFold(strings.TrimSpace(excluded), obs.user) {
			return false
		}
	}
	if rule.Match.ExeRegex != "" {
		re, err := regexp.Compile(rule.Match.ExeRegex)
		if err != nil || !re.MatchString(obs.exe) {
			return false
		}
	}
	if rule.Match.CmdlineRegex != "" {
		re, err := regexp.Compile(rule.Match.CmdlineRegex)
		if err != nil || !re.MatchString(obs.cmdline) {
			return false
		}
	}
	return true
}

func hasAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func processSeverity(level int) pb.Severity {
	if level < 1 {
		return pb.Severity_SEV_HIGH
	}
	if level > 4 {
		level = 4
	}
	// The rule table uses 1=low through 4=critical; protobuf includes INFO.
	return pb.Severity(level + 1)
}
