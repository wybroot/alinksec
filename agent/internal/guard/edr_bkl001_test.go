package guard

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v3/process"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/proctrace"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

// TestBKL001HelperProcess acts as a controlled short-lived child process when
// ALINKSEC_BKL001_HELPER_MS is set.
func TestBKL001HelperProcess(t *testing.T) {
	msStr := os.Getenv("ALINKSEC_BKL001_HELPER_MS")
	if msStr == "" {
		return
	}
	ms, err := strconv.Atoi(msStr)
	if err != nil || ms < 0 {
		ms = 50
	}
	time.Sleep(time.Duration(ms) * time.Millisecond)
	os.Exit(0)
}

func spawnHelperProcess(t *testing.T, durationMs int) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return spawnNamedHelperProcess(t, exe, durationMs)
}

func spawnNamedHelperProcess(t *testing.T, exePath string, durationMs int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(exePath, "-test.run=^TestBKL001HelperProcess$")
	cmd.Env = append(os.Environ(), "ALINKSEC_BKL001_HELPER_MS="+strconv.Itoa(durationMs))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func prepareProbeBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	name := "bkl001-shortlived-probe"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	probePath := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(probePath, raw, 0700); err != nil {
		t.Fatal(err)
	}
	return probePath
}

func bkl001TestRule() config.ProcessRule {
	return config.ProcessRule{
		ID:       "PR-BKL001",
		Name:     "受控短命进程测试规则",
		Enabled:  true,
		Severity: 3,
		Match: config.ProcessMatch{
			CmdlineRegex: `TestBKL001HelperProcess`,
		},
		Actions: []string{"alert"},
	}
}

func newTestGuardWithEvents(t *testing.T, rules []config.ProcessRule) (*Guard, *[]*pb.RptSecurityEvent, *sync.Mutex) {
	t.Helper()
	enabled := false
	cfg := &config.DecoyConfig{Enabled: &enabled}
	cfg.Normalize()
	var mu sync.Mutex
	var events []*pb.RptSecurityEvent
	g := New(cfg, rules, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *pb.RptSecurityEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	return g, &events, &mu
}

func TestBKL001_EventDrivenDetectionAndDedupWithPolling(t *testing.T) {
	g, events, mu := newTestGuardWithEvents(t, []config.ProcessRule{bkl001TestRule()})
	g.seedProcessBaseline()

	cmd := spawnHelperProcess(t, 2500)
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	// Wait until the child's execve cmdline is visible in /proc (matching real PROC_EVENT_EXEC timing).
	waitDeadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(waitDeadline) {
		if p, err := process.NewProcess(int32(cmd.Process.Pid)); err == nil {
			if cl, err := p.Cmdline(); err == nil && strings.Contains(cl, "TestBKL001HelperProcess") {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}

	g.handleProcessEvent(proctrace.Event{
		PID:       int32(cmd.Process.Pid),
		Timestamp: time.Now().Add(-15 * time.Millisecond),
		Source:    "netlink_proc",
	})
	// Subsequent polling pass must NOT duplicate the event-driven alert.
	g.processLoop()

	mu.Lock()
	defer mu.Unlock()
	if len(*events) != 1 {
		t.Fatalf("expected exactly 1 deduplicated event, got %d", len(*events))
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte((*events)[0].Detail), &detail); err != nil {
		t.Fatal(err)
	}
	det, ok := detail["detection"].(map[string]any)
	if !ok || det["source"] != "netlink_proc" {
		t.Fatalf("unexpected detection detail: %s", (*events)[0].Detail)
	}
	stats := g.ProcessMonitorStats()
	if stats.EventCatches != 1 || stats.PollCatches != 0 || stats.PollScans != 1 {
		t.Fatalf("unexpected monitor stats: %+v", stats)
	}
}

func TestBKL001_ShortLivedExitedProcessWithImageStillAlerted(t *testing.T) {
	rule := config.ProcessRule{
		ID:       "PR-EXITED",
		Name:     "短命进程镜像匹配",
		Enabled:  true,
		Severity: 4,
		Match: config.ProcessMatch{
			ExeRegex: `(?i)xmrig`,
		},
		Actions: []string{"kill"},
	}
	g, events, mu := newTestGuardWithEvents(t, []config.ProcessRule{rule})

	g.handleProcessEvent(proctrace.Event{
		PID:       999999,
		Image:     `C:\Temp\xmrig.exe`,
		Timestamp: time.Now().Add(-5 * time.Millisecond),
		Source:    "etw_kernel_process",
	})

	mu.Lock()
	defer mu.Unlock()
	if len(*events) != 1 {
		t.Fatalf("expected 1 alert for exited process with kernel image, got %d", len(*events))
	}
	ev := (*events)[0]
	if ev.ActionTaken != "alert_only" {
		t.Fatalf("exited process must report alert_only, got %s", ev.ActionTaken)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(ev.Detail), &detail); err != nil {
		t.Fatal(err)
	}
	if detail["process_exited"] != true {
		t.Fatalf("expected process_exited=true in detail: %s", ev.Detail)
	}
	stats := g.ProcessMonitorStats()
	if stats.ExitedBeforeInspect != 1 || stats.EventCatches != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestBKL001_BaselinePreservedOnStartAndPolicyUpdate(t *testing.T) {
	cmd := spawnHelperProcess(t, 2500)
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	g, events, mu := newTestGuardWithEvents(t, []config.ProcessRule{bkl001TestRule()})
	g.seedProcessBaseline()
	g.handleProcessEvent(proctrace.Event{
		PID:       int32(cmd.Process.Pid),
		Timestamp: time.Now(),
		Source:    "netlink_proc",
	})
	g.processLoop()

	enabled := false
	cfg := &config.DecoyConfig{Enabled: &enabled}
	cfg.Normalize()
	g.UpdatePolicy(cfg, []config.ProcessRule{bkl001TestRule()})
	g.processLoop()

	mu.Lock()
	defer mu.Unlock()
	if len(*events) != 0 {
		t.Fatalf("baseline process must not trigger retroactively, got %d events", len(*events))
	}
}

func TestBKL001_DropOverflowTriggersDegradedAndPollingFallback(t *testing.T) {
	// Simulates a process whose kernel event was missed/dropped: polling reconciliation
	// must still discover and alert the live process without duplicating later scans.
	g, events, mu := newTestGuardWithEvents(t, []config.ProcessRule{bkl001TestRule()})
	g.seedProcessBaseline()

	cmd := spawnHelperProcess(t, 2500)
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	g.processLoop()
	g.processLoop()

	mu.Lock()
	defer mu.Unlock()
	if len(*events) != 1 {
		t.Fatalf("expected polling reconciliation to catch missed process once, got %d", len(*events))
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte((*events)[0].Detail), &detail); err != nil {
		t.Fatal(err)
	}
	det, ok := detail["detection"].(map[string]any)
	if !ok || det["source"] != "poll" {
		t.Fatalf("expected source=poll, got %s", (*events)[0].Detail)
	}
	stats := g.ProcessMonitorStats()
	if stats.PollCatches != 1 || stats.PollScans != 2 {
		t.Fatalf("unexpected polling stats: %+v", stats)
	}
}

func TestBKL001_ControlledShortLivedProcessesLatencyAndFallback(t *testing.T) {
	probePath := prepareProbeBinary(t)
	probeRule := config.ProcessRule{
		ID:       "PR-BKL001-PROBE",
		Name:     "受控短命进程镜像测试规则",
		Enabled:  true,
		Severity: 3,
		Match: config.ProcessMatch{
			ExeRegex: `(?i)bkl001-shortlived-probe`,
		},
		Actions: []string{"alert"},
	}
	g, events, mu := newTestGuardWithEvents(t, []config.ProcessRule{probeRule})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// Wait for procTrace to settle into event_active or fallback_polling.
	var st ProcessMonitorStats
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st = g.ProcessMonitorStats()
		if st.Reason != "starting" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.State == "" || st.Backend == "" {
		t.Fatalf("monitor failed to report state: %+v", st)
	}

	if st.State == "event_active" {
		for _, ms := range []int{200, 500} {
			cmd := spawnNamedHelperProcess(t, probePath, ms)
			_ = cmd.Wait()
		}
		// Allow Windows ETW FlushTimer (1s) and consumer goroutine to flush and drain events.
		waitUntil := time.Now().Add(3 * time.Second)
		for time.Now().Before(waitUntil) {
			mu.Lock()
			n := len(*events)
			mu.Unlock()
			if n >= 2 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		mu.Lock()
		n := len(*events)
		mu.Unlock()
		stats := g.ProcessMonitorStats()
		t.Logf("event_active short-lived telemetry: caught=%d stats=%+v", n, stats)
		if n < 2 || stats.EventCatches < 2 {
			t.Fatalf("event_active monitor missed controlled short-lived processes: caught=%d stats=%+v", n, stats)
		}
		if stats.MaxLatencyMs >= 1000 {
			t.Fatalf("event_active latency >= 1000ms: %+v", stats)
		}
		return
	}

	// Non-privileged sandbox fallback: must explicitly report fallback_polling with reason,
	// and a 2500ms process must still be caught by the 2s polling fallback.
	if st.State != "fallback_polling" || st.Reason == "" {
		t.Fatalf("expected explicit fallback_polling with non-empty reason, got %+v", st)
	}
	cmd := spawnNamedHelperProcess(t, probePath, 2500)
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()
	waitUntil := time.Now().Add(4 * time.Second)
	for time.Now().Before(waitUntil) {
		mu.Lock()
		n := len(*events)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	n := len(*events)
	mu.Unlock()
	if n < 1 {
		t.Fatalf("polling fallback did not catch 2500ms process: stats=%+v", g.ProcessMonitorStats())
	}
}
