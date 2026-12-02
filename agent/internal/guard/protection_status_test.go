package guard

import (
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/alinksec/alinksec-agent/internal/config"
)

func TestProtectionStatusProcessStatesAndRuleActions(t *testing.T) {
	rules := []config.ProcessRule{
		{ID: "PR-0001", Name: "disabled", Enabled: false, Actions: []string{"kill"}},
	}
	rep := buildProcessReport(rules, ProcessMonitorStats{Backend: "netlink_proc", State: "event_active"})
	if rep.State != "disabled" || rep.Action != "none" || rep.TotalRules != 1 || rep.EnabledRules != 0 {
		t.Fatalf("unexpected disabled process report: %+v", rep)
	}

	rules = append(rules, config.ProcessRule{ID: "PR-0005", Name: "miner", Enabled: true, Actions: []string{"kill", "alert"}})
	degraded := buildProcessReport(rules, ProcessMonitorStats{Backend: "polling_only", State: "fallback_polling"})
	if degraded.State != "degraded" || degraded.Issue != "fallback_polling" || degraded.Action != "kill" || degraded.EnabledRules != 1 || !slices.Equal(degraded.ActiveRuleIDs, []string{"PR-0005"}) {
		t.Fatalf("unexpected fallback process report: %+v", degraded)
	}

	ready := buildProcessReport(rules, ProcessMonitorStats{Backend: "etw_kernel_process", State: "event_active"})
	if ready.State != "ready" || ready.Issue != "" || ready.Action != "kill" || ready.Dependency != "etw_kernel_process" {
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
		[]config.FileRule{{
			ID:      "PR-0002",
			Enabled: true,
			Match:   config.FileMatch{Platforms: []string{runtime.GOOS}, Paths: []string{filepath.Join(workDir, "watched.txt")}},
			Actions: []string{"restore"},
		}},
		[]config.LoginRule{{
			ID:      "PR-0003",
			Enabled: true,
			Match:   config.LoginMatch{Platforms: []string{runtime.GOOS}, FailureThreshold: 5},
			Actions: []string{"block_ip"},
		}},
	)
	snap := grd.ProtectionStatus()
	ft := snap.Engines["file_tamper"]
	if ft.State != "ready" || ft.Action != "restore" || ft.CoverageCount != 1 || !slices.Equal(ft.ActiveRuleIDs, []string{"PR-0002"}) {
		t.Fatalf("unexpected file_tamper report: %+v", ft)
	}
	lg := snap.Engines["login"]
	if runtime.GOOS == "linux" {
		if lg.State != "ready" || lg.Action != "block_ip" || !slices.Equal(lg.ActiveRuleIDs, []string{"PR-0003"}) {
			t.Fatalf("unexpected linux login report: %+v", lg)
		}
	} else {
		if lg.State != "unsupported" || lg.Action != "none" {
			t.Fatalf("unexpected non-linux login report: %+v", lg)
		}
	}
}
