package guard

import (
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestProtectionStatusProcessStatesAndRuleActions(t *testing.T) {
	rules := []config.ProcessRule{
		{ID: "PR-0001", Name: "disabled", Enabled: false, Actions: []string{"kill"}},
	}
	rep := buildProcessReport(rules, ProcessMonitorStats{Backend: "netlink_proc", State: "event_active"})
	if rep.State != "disabled" || rep.Action != "none" || rep.TotalRules != 1 || rep.EnabledRules != 0 {
		t.Fatalf("unexpected disabled process report: %+v", rep)
	}

	rules = append(rules,
		config.ProcessRule{ID: "PR-0005", Name: "miner", Enabled: true, Actions: []string{"kill", "alert"}},
		config.ProcessRule{ID: "PR-0006", Name: "suspicious-shell", Enabled: true, Actions: []string{"alert"}},
	)
	degraded := buildProcessReport(rules, ProcessMonitorStats{Backend: "polling_only", State: "fallback_polling"})
	if degraded.State != "degraded" || degraded.Issue != "fallback_polling" || degraded.Action != "kill" || degraded.EnabledRules != 2 || !slices.Equal(degraded.ActiveRuleIDs, []string{"PR-0005", "PR-0006"}) {
		t.Fatalf("unexpected fallback process report: %+v", degraded)
	}
	if degraded.RuleActions["PR-0005"] != "kill" || degraded.RuleActions["PR-0006"] != "alert_only" {
		t.Fatalf("mixed process rule actions must remain independent: %+v", degraded.RuleActions)
	}

	ready := buildProcessReport(rules, ProcessMonitorStats{Backend: "etw_kernel_process", State: "event_active"})
	if ready.State != "ready" || ready.Issue != "" || ready.Action != "kill" || ready.Dependency != "etw_kernel_process" || ready.RuleActions["PR-0006"] != "alert_only" {
		t.Fatalf("unexpected active process report: %+v", ready)
	}
}

func TestProtectionStatusDecoyHonestDegradationAndReadiness(t *testing.T) {
	disabled := false
	cfg := config.DecoyConfig{Enabled: &disabled}
	cfg.Normalize()
	if rep := buildDecoyReport(cfg, 4, true); rep.State != "disabled" || rep.Action != "none" {
		t.Fatalf("disabled decoy must report disabled/none: %+v", rep)
	}

	enabled := true
	cfg = config.DecoyConfig{Enabled: &enabled, Response: "kill_and_isolate", RateThreshold: 50}
	cfg.Normalize()
	if rep := buildDecoyReport(cfg, 0, true); rep.State != "unavailable" || rep.Issue != "no_decoys_deployed" {
		t.Fatalf("zero decoys must report unavailable: %+v", rep)
	}

	alertOnly := config.DecoyConfig{Enabled: &enabled, Response: "alert_only", RateThreshold: 50}
	alertOnly.Normalize()
	if rep := buildDecoyReport(alertOnly, 3, false); rep.State != "ready" || rep.Action != "alert_only" || rep.CoverageCount != 3 {
		t.Fatalf("alert_only with deployed decoys should be ready: %+v", rep)
	}

	killIsolate := buildDecoyReport(cfg, 4, false)
	if killIsolate.State != "degraded" || killIsolate.Action != "isolate_only" || killIsolate.Issue != "writer_evidence_unavailable" {
		t.Fatalf("missing writer attribution must degrade kill_and_isolate to isolate_only: %+v", killIsolate)
	}

	if runtime.GOOS == "windows" {
		winReady := buildDecoyReport(cfg, 4, true)
		if winReady.State != "ready" || winReady.Action != "kill_and_isolate" || winReady.Dependency != "windows_etw" {
			t.Fatalf("windows with ETW ready should report ready: %+v", winReady)
		}
	}
	if runtime.GOOS == "linux" {
		linuxReady := buildDecoyReport(cfg, 4, true)
		if linuxReady.State != "ready" || linuxReady.Action != "kill_and_isolate" || linuxReady.Dependency != "linux_fanotify" {
			t.Fatalf("linux with fanotify ready should report ready: %+v", linuxReady)
		}
	}
}

func TestGuardProtectionStatusIncludesFileAndLoginSnapshots(t *testing.T) {
	workDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	enabled := true
	cfg := config.DecoyConfig{Enabled: &enabled, Response: "alert_only", Dirs: []string{t.TempDir()}, CountPerDir: 1}
	cfg.Normalize()
	procRules := []config.ProcessRule{{ID: "PR-0001", Enabled: true, Actions: []string{"alert"}}}
	grd := New(&cfg, procRules, workDir, logger, nil)
	grd.UpdateProtection(
		[]config.FileRule{
			{
				ID:      "PR-0002",
				Enabled: true,
				Match:   config.FileMatch{Platforms: []string{runtime.GOOS}, Paths: []string{filepath.Join(workDir, "watched.txt")}},
				Actions: []string{"restore"},
			},
			{
				ID:      "PR-0007",
				Enabled: true,
				Match:   config.FileMatch{Platforms: []string{runtime.GOOS}, Paths: []string{filepath.Join(workDir, "watched-alert.txt")}},
				Actions: []string{"alert"},
			},
		},
		[]config.LoginRule{
			{
				ID:      "PR-0003",
				Enabled: true,
				Match:   config.LoginMatch{Platforms: []string{runtime.GOOS}, FailureThreshold: 5},
				Actions: []string{"block_ip"},
			},
			{
				ID:      "PR-0008",
				Enabled: true,
				Match:   config.LoginMatch{Platforms: []string{runtime.GOOS}, FailureThreshold: 5},
				Actions: []string{"alert"},
			},
		},
	)
	snap := grd.ProtectionStatus()
	ft := snap.Engines["file_tamper"]
	if ft.State != "ready" || ft.Action != "restore" || ft.CoverageCount != 2 ||
		ft.RuleActions["PR-0002"] != "restore" || ft.RuleActions["PR-0007"] != "alert_only" ||
		!slices.Equal(ft.ActiveRuleIDs, []string{"PR-0002", "PR-0007"}) {
		t.Fatalf("unexpected file_tamper report: %+v", ft)
	}
	lg := snap.Engines["login"]
	if runtime.GOOS == "linux" {
		if lg.State != "unavailable" || lg.Action != "none" || lg.Issue != "auth_log_unavailable" || lg.RuleActions != nil {
			t.Fatalf("unexpected initial linux login report without log sources: %+v", lg)
		}
		grd.ObserveLoginSourceStatus("secure", "/var/log/secure", "missing")
		grd.ObserveLoginSourceStatus("auth.log", "/var/log/auth.log", "missing")
		lgMissing := grd.ProtectionStatus().Engines["login"]
		if lgMissing.State != "unavailable" || lgMissing.Issue != "auth_log_missing" {
			t.Fatalf("expected auth_log_missing, got %+v", lgMissing)
		}
		grd.ObserveLoginSourceStatus("auth.log", "/var/log/auth.log", "unreadable")
		lgUnreadable := grd.ProtectionStatus().Engines["login"]
		if lgUnreadable.State != "unavailable" || lgUnreadable.Issue != "auth_log_unreadable" {
			t.Fatalf("expected auth_log_unreadable, got %+v", lgUnreadable)
		}
		grd.ObserveLoginSourceStatus("auth.log", "/var/log/auth.log", "reading")
		lgReady := grd.ProtectionStatus().Engines["login"]
		if lgReady.State != "ready" || lgReady.Issue != "" || lgReady.Action != "block_ip" ||
			lgReady.RuleActions["PR-0003"] != "block_ip" || lgReady.RuleActions["PR-0008"] != "alert_only" ||
			!slices.Equal(lgReady.ActiveRuleIDs, []string{"PR-0003", "PR-0008"}) {
			t.Fatalf("unexpected ready linux login report with one readable source: %+v", lgReady)
		}
		grd.ObserveLoginSourceStatus("auth.log", "/var/log/auth.log", "unreadable")
		if lgDegraded := grd.ProtectionStatus().Engines["login"]; lgDegraded.State != "unavailable" || lgDegraded.Issue != "auth_log_unreadable" {
			t.Fatalf("expected return to unavailable when readable source breaks, got %+v", lgDegraded)
		}
		grd.ObserveLoginSourceStatus("auth.log", "/var/log/auth.log", "reading")
		if lgRecovered := grd.ProtectionStatus().Engines["login"]; lgRecovered.State != "ready" || lgRecovered.Issue != "" {
			t.Fatalf("expected recovery to ready when source returns reading, got %+v", lgRecovered)
		}
	} else {
		if lg.State != "unsupported" || lg.Action != "none" {
			t.Fatalf("unexpected non-linux login report: %+v", lg)
		}
	}
}

func TestLoginMonitorSourceReadinessTransitions(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := newLoginMonitor(t.TempDir(), logger, func(loginBlock, bool) error { return nil })
	m.update([]config.LoginRule{
		{ID: "PR-LOGIN-A", Enabled: true, Match: config.LoginMatch{FailureThreshold: 5}, Actions: []string{"alert"}},
		{ID: "PR-LOGIN-B", Enabled: true, Match: config.LoginMatch{FailureThreshold: 5}, Actions: []string{"block_ip"}},
	})
	if snap := m.snapshot(); snap.SourceReady || snap.SourceIssue != "auth_log_unavailable" {
		t.Fatalf("expected initial unavailable source state, got %+v", snap)
	}
	m.observeSourceStatus("/var/log/secure", "missing")
	m.observeSourceStatus("/var/log/auth.log", "not_regular")
	if snap := m.snapshot(); snap.SourceReady || snap.SourceIssue != "auth_log_not_regular" {
		t.Fatalf("expected not_regular issue, got %+v", snap)
	}
	m.observeSourceStatus("/var/log/auth.log", "reading")
	snap := m.snapshot()
	if !snap.SourceReady || snap.SourceState != "ready" || snap.SourceIssue != "" || snap.RuleActions["PR-LOGIN-A"] != "alert_only" || snap.RuleActions["PR-LOGIN-B"] != "block_ip" {
		t.Fatalf("expected ready source snapshot with mixed rule actions, got %+v", snap)
	}

	// Single existing source blocked by queue refusal -> unavailable + auth_log_delivery_blocked
	m.observeSourceStatus("/var/log/auth.log", "delivery_blocked")
	if snap = m.snapshot(); snap.SourceReady || snap.SourceState != "unavailable" || snap.SourceIssue != "auth_log_delivery_blocked" {
		t.Fatalf("expected auth_log_delivery_blocked when all active sources blocked, got %+v", snap)
	}

	// Two sources configured: one reading, one delivery_blocked -> degraded + auth_log_partial_delivery_blocked
	m.observeSourceStatus("/var/log/secure", "reading")
	if snap = m.snapshot(); snap.SourceReady || snap.SourceState != "degraded" || snap.SourceIssue != "auth_log_partial_delivery_blocked" {
		t.Fatalf("expected partial delivery blockage degradation, got %+v", snap)
	}

	// Recovery -> ready
	m.observeSourceStatus("/var/log/auth.log", "reading")
	if snap = m.snapshot(); !snap.SourceReady || snap.SourceState != "ready" || snap.SourceIssue != "" {
		t.Fatalf("expected ready after delivery recovery, got %+v", snap)
	}

	// Collector stall: advance clock past loginSourceStatusMaxAge without refresh -> unavailable + auth_log_stalled
	base := time.Now()
	nowVal := base
	m.now = func() time.Time { return nowVal }
	m.observeSourceStatus("/var/log/secure", "reading")
	m.observeSourceStatus("/var/log/auth.log", "reading")
	nowVal = base.Add(loginSourceStatusMaxAge + 5*time.Second)
	if snap = m.snapshot(); snap.SourceReady || snap.SourceState != "unavailable" || snap.SourceIssue != "auth_log_stalled" {
		t.Fatalf("expected auth_log_stalled when all sources stop refreshing, got %+v", snap)
	}
	// Refresh only one of two sources -> degraded + auth_log_partial_stalled
	m.observeSourceStatus("/var/log/auth.log", "reading")
	if snap = m.snapshot(); snap.SourceReady || snap.SourceState != "degraded" || snap.SourceIssue != "auth_log_partial_stalled" {
		t.Fatalf("expected auth_log_partial_stalled when 1 of 2 sources refreshes, got %+v", snap)
	}
}

func TestLoginReadinessUsesCompletedPollOnly(t *testing.T) {
	m := newLoginMonitor(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	now := time.Now()
	m.now = func() time.Time { return now }
	check := func(state, issue string) {
		t.Helper()
		if got := m.snapshot(); got.SourceState != state || got.SourceIssue != issue {
			t.Errorf("got %s/%s, want %s/%s", got.SourceState, got.SourceIssue, state, issue)
		}
	}
	m.observeSourceStatus("secure", "delivery_blocked")
	m.observe("secure", []*pb.LogLine{{Fields: map[string]string{
		"record_kind": "collection_status", "path": "secure", "status": "reading",
	}}})
	check("unavailable", "auth_log_delivery_blocked")
	m.observeSourceStatus("secure", "cursor_write_failed")
	check("degraded", "auth_log_cursor_invalid")
	now = now.Add(loginSourceStatusMaxAge + time.Second)
	check("unavailable", "auth_log_stalled")
	m.observeSourceStatus("secure", "unreadable")
	m.observeSourceStatus("auth.log", "unreadable")
	check("unavailable", "auth_log_unreadable")
	m.observeSourceStatus("auth.log", "missing")
	m.observeSourceStatus("secure", "reading")
	now = now.Add(loginSourceStatusMaxAge)
	check("ready", "")
	now = now.Add(time.Millisecond)
	check("unavailable", "auth_log_stalled")
	m.observeSourceStatus("secure", "reading")
	for status, issue := range map[string]string{
		"cursor_invalid": "auth_log_cursor_invalid",
		"not_regular":    "auth_log_not_regular",
		"unreadable":     "auth_log_unreadable",
	} {
		m.observeSourceStatus("auth.log", status)
		check("degraded", issue)
	}
	m.observeSourceStatus("auth.log", "missing")
	check("ready", "")
	now = now.Add(-time.Minute)
	check("unavailable", "auth_log_stalled")
}
