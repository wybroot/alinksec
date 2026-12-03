package guard

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/proto"
)

func boolPtr(v bool) *bool {
	return &v
}

func triggerRateBurst(t *testing.T, g *Guard, watchDir string) {
	t.Helper()
	t0 := time.Now().Add(-10 * time.Second)
	for i := 0; i < 6; i++ {
		writeTestFile(t, filepath.Join(watchDir, fmt.Sprintf("live_%02d.txt", i)), deterministicPlainText("live", 2048), t0)
	}
	g.rateLoop() // baseline

	t1 := time.Now().Add(time.Second)
	for i := 0; i < 6; i++ {
		writeTestFile(t, filepath.Join(watchDir, fmt.Sprintf("live_%02d.txt", i)), deterministicCipherBytes(fmt.Sprintf("burst-%d", i), 2048), t1)
	}
	g.rateLoop()
}

func tamperFirstDecoy(t *testing.T, workDir string) string {
	t.Helper()
	decoys := newDecoyManager(&config.DecoyConfig{}, workDir).knownDecoys()
	if len(decoys) == 0 {
		t.Fatal("expected at least 1 deployed decoy")
	}
	target := decoys[0]
	if err := os.WriteFile(target, []byte("tampered-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	return target
}

func TestRansomRuleIndependence_FourSwitchCombinations(t *testing.T) {
	cases := []struct {
		name           string
		decoyEnabled   bool
		rateEnabled    bool
		wantDecoyFiles int
		wantDecoyEv    int
		wantRateEv     int
	}{
		{name: "both_enabled", decoyEnabled: true, rateEnabled: true, wantDecoyFiles: 2, wantDecoyEv: 1, wantRateEv: 1},
		{name: "decoy_only", decoyEnabled: true, rateEnabled: false, wantDecoyFiles: 2, wantDecoyEv: 1, wantRateEv: 0},
		{name: "behavior_only", decoyEnabled: false, rateEnabled: true, wantDecoyFiles: 0, wantDecoyEv: 0, wantRateEv: 1},
		{name: "both_disabled", decoyEnabled: false, rateEnabled: false, wantDecoyFiles: 0, wantDecoyEv: 0, wantRateEv: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoyDir := t.TempDir()
			watchDir := t.TempDir()
			workDir := t.TempDir()

			cfg := &config.DecoyConfig{
				Enabled:       boolPtr(tc.decoyEnabled),
				Response:      "alert_only",
				RateEnabled:   boolPtr(tc.rateEnabled),
				RateResponse:  "alert_only",
				Dirs:          []string{decoyDir},
				WatchTrees:    []string{watchDir},
				CountPerDir:   2,
				RateWindowSec: 10,
				RateThreshold: 4,
			}
			cfg.Normalize()

			var events []*proto.RptSecurityEvent
			g := New(cfg, nil, workDir, slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *proto.RptSecurityEvent) {
				events = append(events, ev)
			})
			g.initialDeploy()

			decoys := newDecoyManager(cfg, workDir).knownDecoys()
			if len(decoys) != tc.wantDecoyFiles {
				t.Fatalf("deployed decoys = %d, want %d", len(decoys), tc.wantDecoyFiles)
			}

			if tc.decoyEnabled {
				tamperFirstDecoy(t, workDir)
			} else {
				// Even if a file exists in decoyDir, healthLoop must not deploy or emit events when PR-0010 is disabled.
				writeTestFile(t, filepath.Join(decoyDir, "preexisting.txt"), []byte("user-file"), time.Now())
			}
			g.healthLoop()

			decoyCount := 0
			for _, ev := range events {
				if ev.RuleId == ruleDecoyID {
					decoyCount++
				}
			}
			if decoyCount != tc.wantDecoyEv {
				t.Fatalf("PR-0010 events = %d, want %d", decoyCount, tc.wantDecoyEv)
			}

			events = nil
			triggerRateBurst(t, g, watchDir)
			rateCount := 0
			for _, ev := range events {
				if ev.RuleId == ruleRateID {
					rateCount++
				}
			}
			if rateCount != tc.wantRateEv {
				t.Fatalf("PR-0011 events = %d, want %d", rateCount, tc.wantRateEv)
			}
		})
	}
}

func TestRansomRuleIndependence_ActionsDoNotLeakAcrossRules(t *testing.T) {
	cases := []struct {
		name           string
		decoyResponse  string
		rateResponse   string
		wantDecoyAct   string
		wantRateAct    string
		wantDecoyKills int
		wantRateKills  int
		wantDecoyIso   int
		wantRateIso    int
	}{
		{
			name:           "decoy_kill_and_isolate_rate_alert_only",
			decoyResponse:  "kill_and_isolate",
			rateResponse:   "alert_only",
			wantDecoyAct:   "killed_isolation_pending",
			wantRateAct:    "alert_only",
			wantDecoyKills: 1,
			wantRateKills:  0,
			wantDecoyIso:   1,
			wantRateIso:    0,
		},
		{
			name:           "decoy_alert_only_rate_kill_and_isolate",
			decoyResponse:  "alert_only",
			rateResponse:   "kill_and_isolate",
			wantDecoyAct:   "alert_only",
			wantRateAct:    "killed_isolation_pending",
			wantDecoyKills: 0,
			wantRateKills:  1,
			wantDecoyIso:   0,
			wantRateIso:    1,
		},
		{
			name:           "decoy_kill_only_rate_alert_only",
			decoyResponse:  "kill",
			rateResponse:   "alert_only",
			wantDecoyAct:   "killed",
			wantRateAct:    "alert_only",
			wantDecoyKills: 1,
			wantRateKills:  0,
			wantDecoyIso:   0,
			wantRateIso:    0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoyDir := t.TempDir()
			watchDir := t.TempDir()
			workDir := t.TempDir()

			cfg := &config.DecoyConfig{
				Enabled:       boolPtr(true),
				Response:      tc.decoyResponse,
				RateEnabled:   boolPtr(true),
				RateResponse:  tc.rateResponse,
				Dirs:          []string{decoyDir},
				WatchTrees:    []string{watchDir},
				CountPerDir:   1,
				RateWindowSec: 10,
				RateThreshold: 4,
			}
			cfg.Normalize()

			var events []*proto.RptSecurityEvent
			g := New(cfg, nil, workDir, slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *proto.RptSecurityEvent) {
				events = append(events, ev)
			})

			kills := 0
			isos := 0
			g.attribFn = func(ruleID string, _ []string, _ time.Time, detail map[string]any) (*suspectProc, func() error) {
				detail["attribution"] = map[string]any{"status": "attributed", "rule": ruleID}
				return &suspectProc{Pid: 4242, Exe: "/tmp/sim-ransom"}, func() error {
					kills++
					return nil
				}
			}
			g.isolateFn = func(_ string) error {
				isos++
				return nil
			}

			g.initialDeploy()
			tamperFirstDecoy(t, workDir)
			g.healthLoop()
			if len(events) != 1 {
				t.Fatalf("decoy events = %d, want 1", len(events))
			}
			if events[0].ActionTaken != tc.wantDecoyAct || kills != tc.wantDecoyKills || isos != tc.wantDecoyIso {
				t.Fatalf("PR-0010 action=%s kills=%d isos=%d, want action=%s kills=%d isos=%d",
					events[0].ActionTaken, kills, isos, tc.wantDecoyAct, tc.wantDecoyKills, tc.wantDecoyIso)
			}
			var decoyDetail map[string]any
			if err := json.Unmarshal([]byte(events[0].Detail), &decoyDetail); err != nil {
				t.Fatal(err)
			}
			if decoyDetail["response"] != tc.decoyResponse {
				t.Fatalf("PR-0010 detail.response = %v, want %s", decoyDetail["response"], tc.decoyResponse)
			}

			events = nil
			kills = 0
			isos = 0
			triggerRateBurst(t, g, watchDir)
			if len(events) != 1 {
				t.Fatalf("rate events = %d, want 1", len(events))
			}
			if events[0].ActionTaken != tc.wantRateAct || kills != tc.wantRateKills || isos != tc.wantRateIso {
				t.Fatalf("PR-0011 action=%s kills=%d isos=%d, want action=%s kills=%d isos=%d",
					events[0].ActionTaken, kills, isos, tc.wantRateAct, tc.wantRateKills, tc.wantRateIso)
			}
			var rateDetail map[string]any
			if err := json.Unmarshal([]byte(events[0].Detail), &rateDetail); err != nil {
				t.Fatal(err)
			}
			if rateDetail["response"] != tc.rateResponse {
				t.Fatalf("PR-0011 detail.response = %v, want %s", rateDetail["response"], tc.rateResponse)
			}
		})
	}
}

func TestRansomRuleIndependence_HotUpdateAndCoverage(t *testing.T) {
	decoyDir := t.TempDir()
	watchDir := t.TempDir()
	workDir := t.TempDir()

	initial := &config.DecoyConfig{
		Enabled:       boolPtr(true),
		Response:      "kill_and_isolate",
		RateEnabled:   boolPtr(false),
		RateResponse:  "alert_only",
		Dirs:          []string{decoyDir},
		WatchTrees:    []string{watchDir},
		CountPerDir:   1,
		RateWindowSec: 10,
		RateThreshold: 4,
	}
	initial.Normalize()

	var events []*proto.RptSecurityEvent
	g := New(initial, nil, workDir, slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *proto.RptSecurityEvent) {
		events = append(events, ev)
	})
	g.initialDeploy()
	snap := g.ProtectionStatus().Engines["decoy"]
	if !slices.Equal(snap.ActiveRuleIDs, []string{ruleDecoyID}) || snap.RuleActions[ruleDecoyID] == "" {
		t.Fatalf("unexpected initial decoy coverage: %+v", snap)
	}

	// Hot-update: disable PR-0010, enable PR-0011 with alert_only.
	updated := &config.DecoyConfig{
		Enabled:       boolPtr(false),
		Response:      "kill_and_isolate",
		RateEnabled:   boolPtr(true),
		RateResponse:  "alert_only",
		Dirs:          []string{decoyDir},
		WatchTrees:    []string{watchDir},
		CountPerDir:   1,
		RateWindowSec: 10,
		RateThreshold: 4,
	}
	g.UpdatePolicy(updated, nil)

	snap2 := g.ProtectionStatus().Engines["decoy"]
	if snap2.State != "ready" || snap2.Action != "alert_only" || !slices.Equal(snap2.ActiveRuleIDs, []string{ruleRateID}) ||
		snap2.RuleActions[ruleRateID] != "alert_only" || snap2.RuleStates[ruleRateID] != "ready" {
		t.Fatalf("unexpected behavior-only coverage after UpdatePolicy: %+v", snap2)
	}

	g.healthLoop()
	if len(events) != 0 {
		t.Fatalf("disabled PR-0010 emitted %d events", len(events))
	}
	triggerRateBurst(t, g, watchDir)
	if len(events) != 1 || events[0].RuleId != ruleRateID || events[0].ActionTaken != "alert_only" {
		t.Fatalf("unexpected behavior event after hot update: %+v", events)
	}

	// Check mixed-action coverage report when both enabled.
	rep := buildDecoyReport(config.DecoyConfig{
		Enabled:      boolPtr(true),
		Response:     "kill_and_isolate",
		RateEnabled:  boolPtr(true),
		RateResponse: "alert_only",
	}, 3, runtime.GOOS == "windows")
	if !slices.Equal(rep.ActiveRuleIDs, []string{ruleDecoyID, ruleRateID}) {
		t.Fatalf("ActiveRuleIDs = %v, want [PR-0010 PR-0011]", rep.ActiveRuleIDs)
	}
	if rep.RuleActions[ruleRateID] != "alert_only" || rep.RuleStates[ruleRateID] != "ready" {
		t.Fatalf("PR-0011 mixed rule status = (%s, %s), want (ready, alert_only)", rep.RuleStates[ruleRateID], rep.RuleActions[ruleRateID])
	}
}
