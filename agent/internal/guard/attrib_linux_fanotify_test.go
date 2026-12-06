//go:build linux

package guard

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/linuxtrace"
	"github.com/alinksec/alinksec-agent/internal/proto"
)

func TestLinuxFanotifyHelper(t *testing.T) {
	mode := os.Getenv("ALINKSEC_FANOTIFY_HELPER")
	if mode == "" {
		return
	}
	target := os.Getenv("ALINKSEC_FANOTIFY_PATH")
	switch mode {
	case "write", "write_exit":
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("controlled-ransom-write\n"); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Sync()
		_ = f.Close()
		if mode == "write_exit" {
			return
		}
	case "rename":
		if err := os.Rename(target, target+".locked"); err != nil {
			t.Fatal(err)
		}
	case "read":
		if _, err := os.ReadFile(target); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
	fmt.Println("READY")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

type fanotifyChild struct {
	pid    int
	stdin  io.WriteCloser
	cmd    *exec.Cmd
	exited chan struct{}
}

func (c *fanotifyChild) alive() bool {
	if c == nil || c.pid <= 0 {
		return false
	}
	select {
	case <-c.exited:
		return false
	default:
	}
	return syscall.Kill(c.pid, 0) == nil
}

func startFanotifyHelper(t *testing.T, mode, path string) *fanotifyChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLinuxFanotifyHelper$")
	cmd.Env = append(os.Environ(), "ALINKSEC_FANOTIFY_HELPER="+mode, "ALINKSEC_FANOTIFY_PATH="+path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	ready := false
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == "READY" {
			ready = true
			break
		}
	}
	if !ready {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		cancel()
		t.Fatalf("helper %s did not signal READY (err=%v)", mode, scanner.Err())
		return nil
	}
	_ = stdout.Close()
	child := &fanotifyChild{
		pid:    cmd.Process.Pid,
		stdin:  stdin,
		cmd:    cmd,
		exited: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(child.exited)
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		if child.alive() {
			_ = cmd.Process.Kill()
		}
		<-child.exited
		cancel()
	})
	return child
}

func waitFanotifyReady(t *testing.T, g *Guard) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st := g.linuxTrace.Status(); st.Status == "ready" {
			return
		} else if st.Status == "unavailable" {
			t.Fatalf("linuxtrace became unavailable: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("linuxtrace did not become ready: %+v", g.linuxTrace.Status())
}

func waitLookupStatus(t *testing.T, m *linuxtrace.Monitor, files []string, since time.Time, want string) linuxtrace.Result {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last linuxtrace.Result
	for time.Now().Before(deadline) {
		last = m.Lookup(files, since)
		if last.Status == want {
			return last
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("lookup status=%q want=%q for %v: %+v (counters=%v recent=%+v)", last.Status, want, files, last, m.Counters(), m.RecentWrites())
	return last
}

func TestNativeLinuxFanotifyRansomAttribution(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("ALINKSEC_LINUX_FANOTIFY_NATIVE_REQUIRED") == "true" {
			t.Fatal("ALINKSEC_LINUX_FANOTIFY_NATIVE_REQUIRED=true requires root / CAP_SYS_ADMIN")
		}
		// Unprivileged mode must fail closed cleanly and never return a kill target.
		dir := t.TempDir()
		enabled := true
		cfg := &config.DecoyConfig{Enabled: &enabled, Response: "kill", Dirs: []string{dir}, RateWindowSec: 10}
		cfg.Normalize()
		g := New(cfg, nil, dir, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stopAttr := g.runAttribution(ctx)
		defer stopAttr()
		g.configureAttribution()
		deadline := time.Now().Add(3 * time.Second)
		for g.linuxTrace.Status().Status == "starting" && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if st := g.linuxTrace.Status(); st.Status != "unavailable" {
			t.Fatalf("unprivileged fanotify expected unavailable, got %+v", st)
		}
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleDecoyID, []string{filepath.Join(dir, "decoy.txt")}, time.Now().Add(-time.Second), detail)
		if proc != nil || terminate == nil || terminate() == nil {
			t.Fatalf("unprivileged mode must deny termination: proc=%v", proc)
		}
		t.Skip("skipping privileged fanotify kernel scenarios without root")
	}

	dir := t.TempDir()
	workDir := t.TempDir()
	enabled := true
	cfg := &config.DecoyConfig{
		Enabled:       &enabled,
		Response:      "kill",
		RateEnabled:   &enabled,
		RateResponse:  "kill",
		Dirs:          []string{dir},
		WatchTrees:    []string{dir},
		CountPerDir:   1,
		RateWindowSec: 10,
		RateThreshold: 10,
	}
	cfg.Normalize()

	var selfEvents []*proto.RptSecurityEvent
	g := New(cfg, nil, workDir, slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *proto.RptSecurityEvent) {
		selfEvents = append(selfEvents, ev)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopAttr := g.runAttribution(ctx)
	defer stopAttr()
	g.initialDeploy()
	g.configureAttribution()
	waitFanotifyReady(t, g)
	time.Sleep(10 * time.Millisecond)

	// 1. Live writer modifies decoy while unrelated reader & neighbor writer are active -> kills ONLY writer.
	t.Run("live_writer_terminated_without_touching_neighbors", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-1.txt")
		business := filepath.Join(dir, "business-1.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(business, []byte("biz\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		reader := startFanotifyHelper(t, "read", decoy)
		neighbor := startFanotifyHelper(t, "write", business)
		writer := startFanotifyHelper(t, "write", decoy)

		waitLookupStatus(t, g.linuxTrace, []string{decoy}, since, "attributed")
		ev := g.respondSince("decoy_tamper", ruleDecoyID, ruleDecoyName, []string{decoy}, []string{decoy}, since)
		if ev.ActionTaken != "killed" {
			t.Fatalf("expected action killed, got %s (detail=%s)", ev.ActionTaken, ev.Detail)
		}
		deadline := time.Now().Add(2 * time.Second)
		for writer.alive() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if writer.alive() {
			t.Fatalf("writer pid %d still alive after termination", writer.pid)
		}
		if !reader.alive() {
			t.Fatalf("unrelated reader pid %d was terminated", reader.pid)
		}
		if !neighbor.alive() {
			t.Fatalf("unrelated neighbor writer pid %d was terminated", neighbor.pid)
		}
	})

	// 2. Rename operation -> attributed by new target path.
	t.Run("live_rename_attributed", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-2.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		renamer := startFanotifyHelper(t, "rename", decoy)
		locked := decoy + ".locked"
		res := waitLookupStatus(t, g.linuxTrace, []string{locked}, since, "attributed")
		if len(res.Writes) == 0 || res.Writes[0].Operation != "rename" {
			t.Fatalf("expected rename write evidence, got %+v", res)
		}
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleRateID, []string{locked}, since, detail)
		if proc == nil || int(proc.Pid) != renamer.pid {
			t.Fatalf("unexpected proc=%+v want pid=%d (detail=%v)", proc, renamer.pid, detail)
		}
		if err := terminate(); err != nil {
			t.Fatalf("terminate failed: %v", err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for renamer.alive() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if renamer.alive() {
			t.Fatalf("renamer pid %d still alive", renamer.pid)
		}
	})

	// 3. Read-only access -> unattributed, reader stays alive.
	t.Run("readonly_reader_not_attributed", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-3.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		reader := startFanotifyHelper(t, "read", decoy)
		time.Sleep(100 * time.Millisecond)
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleDecoyID, []string{decoy}, since, detail)
		if proc != nil || terminate() == nil {
			t.Fatalf("reader must not be attributed: proc=%+v detail=%v", proc, detail)
		}
		if !reader.alive() {
			t.Fatalf("reader pid %d exited unexpectedly", reader.pid)
		}
	})

	// 4. Neighbor write -> decoy lookup stays unattributed, neighbor stays alive.
	t.Run("neighbor_writer_not_attributed", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-4.txt")
		business := filepath.Join(dir, "business-4.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(business, []byte("biz\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		neighbor := startFanotifyHelper(t, "write", business)
		waitLookupStatus(t, g.linuxTrace, []string{business}, since, "attributed")
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleDecoyID, []string{decoy}, since, detail)
		if proc != nil || terminate() == nil {
			t.Fatalf("neighbor writer must not be attributed to decoy: proc=%+v detail=%v", proc, detail)
		}
		if !neighbor.alive() {
			t.Fatalf("neighbor pid %d exited unexpectedly", neighbor.pid)
		}
	})

	// 5. Multiple distinct writers -> ambiguous/multiple_writers, both survive.
	t.Run("multiple_writers_ambiguous_denied", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-5.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		w1 := startFanotifyHelper(t, "write", decoy)
		w2 := startFanotifyHelper(t, "write", decoy)
		res := waitLookupStatus(t, g.linuxTrace, []string{decoy}, since, "ambiguous")
		if res.Reason != "multiple_writers" {
			t.Fatalf("expected multiple_writers, got %+v", res)
		}
		ev := g.respondSince("decoy_tamper", ruleDecoyID, ruleDecoyName, []string{decoy}, []string{decoy}, since)
		if ev.ActionTaken != "alert_only" {
			t.Fatalf("ambiguous attribution must not kill: action=%s", ev.ActionTaken)
		}
		if !w1.alive() || !w2.alive() {
			t.Fatalf("ambiguous writers must remain alive (w1=%v w2=%v)", w1.alive(), w2.alive())
		}
	})

	// 6. Exited writer -> attribution denied cleanly.
	t.Run("exited_writer_denied", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-6.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxFanotifyHelper$")
		cmd.Env = append(os.Environ(), "ALINKSEC_FANOTIFY_HELPER=write_exit", "ALINKSEC_FANOTIFY_PATH="+decoy)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write_exit helper failed: %v: %s", err, out)
		}
		time.Sleep(100 * time.Millisecond)
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleDecoyID, []string{decoy}, since, detail)
		if proc != nil || terminate() == nil {
			t.Fatalf("exited writer must be denied: proc=%+v detail=%v", proc, detail)
		}
	})

	// 7. Wrong process instance start time (PID reuse protection) -> refused.
	t.Run("pid_reuse_wrong_starttime_refused", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-7.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		benign := startFanotifyHelper(t, "read", decoy)
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", benign.pid))
		err := linuxtrace.Terminate(linuxtrace.Identity{
			PID:     uint32(benign.pid),
			Created: 1, // mismatched start time
			Image:   exe,
		})
		if err == nil {
			t.Fatal("expected mismatched starttime termination to fail")
		}
		if !benign.alive() {
			t.Fatalf("benign pid %d was terminated despite mismatched starttime", benign.pid)
		}
	})

	if rep := g.ProtectionStatus().Engines["decoy"]; rep.State != "ready" || rep.Dependency != "linux_fanotify" {
		t.Fatalf("expected ready linux_fanotify protection status, got %+v", rep)
	}

	// 8. Policy changed to alert_only before termination -> denied.
	t.Run("policy_changed_before_terminate_denied", func(t *testing.T) {
		decoy := filepath.Join(dir, "decoy-8.txt")
		if err := os.WriteFile(decoy, []byte("init\n"), 0600); err != nil {
			t.Fatal(err)
		}
		since := time.Now()
		time.Sleep(5 * time.Millisecond)

		writer := startFanotifyHelper(t, "write", decoy)
		waitLookupStatus(t, g.linuxTrace, []string{decoy}, since, "attributed")
		detail := map[string]any{}
		proc, terminate := g.attributeResponseForRule(ruleDecoyID, []string{decoy}, since, detail)
		if proc == nil {
			t.Fatalf("expected initial attribution, got detail=%v", detail)
		}

		alertOnlyCfg := &config.DecoyConfig{
			Enabled:       &enabled,
			Response:      "alert_only",
			RateEnabled:   &enabled,
			RateResponse:  "alert_only",
			Dirs:          []string{dir},
			WatchTrees:    []string{dir},
			CountPerDir:   1,
			RateWindowSec: 10,
		}
		g.UpdatePolicy(alertOnlyCfg, nil)
		err := terminate()
		if err == nil || !strings.Contains(err.Error(), "policy changed") {
			t.Fatalf("expected policy-changed refusal, got %v", err)
		}
		if !writer.alive() {
			t.Fatalf("writer pid %d was killed after policy changed to alert_only", writer.pid)
		}
	})
	_ = selfEvents
}
