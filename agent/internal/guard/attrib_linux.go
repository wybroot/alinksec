//go:build linux

package guard

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/alinksec/alinksec-agent/internal/linuxtrace"
	"github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/shirou/gopsutil/v3/process"
)

func (g *Guard) configureAttribution() {
	if g.linuxTrace == nil {
		return
	}
	c := g.cur()
	var roots []string
	if c.DecoyEnabled() {
		roots = append(roots, g.deployDirs()...)
	}
	if c.BehaviorEnabled() {
		if len(c.WatchTrees) > 0 {
			roots = append(roots, c.WatchTrees...)
		} else {
			roots = append(roots, g.deployDirs()...)
		}
	}
	g.linuxTrace.Configure(roots, time.Duration(c.RateWindowSec)*time.Second)
	g.mu.Lock()
	g.healthSince = time.Now()
	g.rateSince = time.Now()
	g.mu.Unlock()
}

func (g *Guard) runAttribution(ctx context.Context) func() {
	if g.linuxTrace == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { g.linuxTrace.Run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func (g *Guard) reportAttributionStatus() {
	if g.linuxTrace == nil {
		return
	}
	r := g.linuxTrace.Status()
	key := r.Status + ":" + r.Reason
	g.mu.Lock()
	changed := g.traceStatus != key
	g.traceStatus = key
	g.mu.Unlock()
	if changed {
		g.log.Info("Linux 勒索归因采集状态", "status", r.Status, "reason", r.Reason)
		severity := proto.Severity_SEV_INFO
		if r.Status == "unavailable" {
			severity = proto.Severity_SEV_MEDIUM
		}
		if g.report != nil {
			g.report(&proto.RptSecurityEvent{
				RuleId:      "linux-ransom-attribution",
				RuleName:    "Linux 勒索归因采集",
				Type:        "self_defense",
				Severity:    severity,
				ActionTaken: "alert_only",
				Detail:      mustJSON(map[string]any{"attribution": r}),
				EventTs:     time.Now().UnixMilli(),
			})
		}
	}
}

// attributeResponse binds a Linux write/rename event to a verified kernel pidfd
// and process start-time instance via fanotify, refusing termination whenever
// trusted writer evidence is unavailable, ambiguous, or changed.
func (g *Guard) attributeResponse(files []string, since time.Time, detail map[string]any) (*suspectProc, func() error) {
	return g.attributeResponseForRule(ruleDecoyID, files, since, detail)
}

func (g *Guard) attributeResponseForRule(ruleID string, files []string, since time.Time, detail map[string]any) (*suspectProc, func() error) {
	deny := func() error { return fmt.Errorf("no verified Linux writer identity") }
	if g.linuxTrace == nil || g.linuxTrace.Status().Status == "disabled" {
		detail["attribution"] = map[string]any{
			"source": linuxtrace.SourceName,
			"status": "unavailable",
			"reason": "writer_evidence_unavailable",
		}
		return nil, deny
	}

	r := g.linuxTrace.Lookup(files, since)
	detail["attribution"] = r
	if r.Status != "attributed" || r.Process == nil {
		return nil, deny
	}

	if _, err := linuxtrace.VerifyLiveIdentity(*r.Process); err != nil {
		r.Status = "unattributed"
		r.Reason = "writer_identity_changed"
		detail["attribution"] = r
		return nil, deny
	}

	p, err := process.NewProcess(int32(r.Process.PID))
	if err != nil {
		r.Status = "unattributed"
		r.Reason = "writer_exited"
		detail["attribution"] = r
		return nil, deny
	}
	sp := takeForensics(p)
	if sp == nil || strings.TrimSuffix(sp.Exe, " (deleted)") != strings.TrimSuffix(r.Process.Image, " (deleted)") {
		r.Status = "unattributed"
		r.Reason = "writer_identity_changed"
		detail["attribution"] = r
		return nil, deny
	}

	return sp, func() error {
		c := g.cur()
		ruleEnabled, ruleResponse := c.RulePolicy(ruleID)
		if !ruleEnabled || (ruleResponse != "kill" && ruleResponse != "kill_and_isolate") || g.excluded(sp.Exe) {
			return fmt.Errorf("response policy changed")
		}
		latest := g.linuxTrace.Lookup(files, since)
		if latest.Status != "attributed" || latest.Process == nil || *latest.Process != *r.Process {
			return fmt.Errorf("attribution evidence is no longer valid")
		}
		return linuxtrace.Terminate(*r.Process)
	}
}
