//go:build linux

package logcollect

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/guard"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestLoginSourceAdmissionAndRecovery(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	off := false
	var alerts []*pb.RptSecurityEvent
	g := guard.New(&config.DecoyConfig{Enabled: &off}, nil, dir, log, func(e *pb.RptSecurityEvent) {
		alerts = append(alerts, e)
	})
	g.UpdateProtection(nil, []config.LoginRule{{
		ID: "PR-LOGIN", Enabled: true, Actions: []string{"alert"},
		Match: config.LoginMatch{FailureThreshold: 2},
	}})
	secure, auth := filepath.Join(dir, "secure"), filepath.Join(dir, "auth.log")
	refuse := false
	var accepted, refused []string
	c := New(dir, log, func(source string, lines []*pb.LogLine) bool {
		for _, line := range rawOnly(lines) {
			id := line.Fields["source_event_id"]
			if refuse {
				refused = append(refused, id)
				return false
			}
			accepted = append(accepted, id)
		}
		g.ObserveLoginLogs("secure", lines)
		return true
	})
	c.SetStatusHandler(g.ObserveLoginSourceStatus)
	check := func(stage, state, issue, action string) {
		t.Helper()
		r := g.ProtectionStatus().Engines["login"]
		if r.State != state || r.Issue != issue || r.Action != action {
			t.Errorf("%s: got %q/%q/%q, want %q/%q/%q", stage, r.State, r.Issue, r.Action, state, issue, action)
		}
	}
	c.tailFile(secure, "secure")
	c.tailFile(auth, "auth.log")
	check("missing", "unavailable", "auth_log_missing", "none")
	put(t, secure, nil)
	c.tailFile(secure, "secure")
	check("idle", "ready", "", "alert_only")
	// A second path that exists but cannot be read must not be confused with an absent path.
	if err := os.Symlink(secure, auth); err != nil {
		t.Fatal(err)
	}
	c.tailFile(auth, "auth.log")
	check("unsafe path", "degraded", "auth_log_unreadable", "alert_only")
	if err := os.Remove(auth); err != nil {
		t.Fatal(err)
	}
	put(t, auth, nil)
	c.tailFile(auth, "auth.log")
	check("recovered", "ready", "", "alert_only")

	refuse = true
	sample := []byte(time.Now().Format(time.RFC3339) + " host sshd[123]: Failed password for test from 192.0.2.8 port 50000 ssh2\n")
	put(t, auth, sample)
	c.tailFile(auth, "auth.log")
	check("partial refusal", "degraded", "auth_log_partial_delivery_blocked", "alert_only")
	put(t, secure, sample)
	c.tailFile(secure, "secure")
	c.tailFile(auth, "auth.log")
	check("all refused", "unavailable", "auth_log_delivery_blocked", "none")
	if c.files[auth].Offset != 0 || c.files[secure].Offset != 0 || len(refused) != 3 || len(accepted) != 0 || len(alerts) != 0 {
		t.Fatal("queue refusal must not advance either cursor or deliver any record")
	}
	refuse = false
	for range 2 {
		c.tailFile(auth, "auth.log")
		c.tailFile(secure, "secure")
	}
	check("both resumed", "ready", "", "alert_only")
	if len(alerts) != 1 || alerts[0].GetType() != "login_crack" || alerts[0].GetActionTaken() != "alert_only" {
		t.Fatal("the recovered records must reach the login monitor and produce one alert")
	}
	if len(accepted) != 2 || accepted[0] == "" || accepted[0] != refused[0] || accepted[0] != refused[2] ||
		accepted[1] != refused[1] || accepted[0] == accepted[1] {
		t.Fatal("expected one admission per original event identity")
	}
}

func TestCursorWriteFailureIsVisibleWithoutReplayingAdmittedLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secure")
	var got []*pb.LogLine
	c := testCollector(t, dir, &got)
	var status string
	c.SetStatusHandler(func(_, _, s string) { status = s })
	poll := func(want string, count int) {
		t.Helper()
		status = ""
		c.tailFile(path, "secure")
		if status != want || len(rawOnly(got)) != count {
			t.Errorf("got status %q and %d admissions, want %q and %d", status, len(rawOnly(got)), want, count)
		}
	}
	put(t, path, []byte("first\n"))
	statePath := c.statePath
	c.statePath = dir // atomic replacement cannot overwrite a directory, even as root
	poll("cursor_invalid", 0)
	c.statePath = statePath
	poll("reading", 1)
	put(t, path, []byte("first\nsecond\n"))
	c.statePath = dir
	poll("cursor_write_failed", 2)
	c.statePath = statePath
	poll("reading", 2)
	restarted := testCollector(t, dir, &got)
	restarted.tailFile(path, "secure")
	if len(rawOnly(got)) != 2 {
		t.Fatal("recovery did not persist the last admitted offset")
	}
}

func TestLoginSourcePermissionChanges(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secure")
	put(t, path, nil)
	var got []*pb.LogLine
	c := testCollector(t, dir, &got)
	var status string
	c.SetStatusHandler(func(_, _, s string) { status = s })
	for _, step := range []struct {
		mode os.FileMode
		want string
	}{{0600, "reading"}, {0000, "unreadable"}, {0600, "reading"}} {
		if err := os.Chmod(path, step.mode); err != nil {
			t.Fatal(err)
		}
		if step.mode == 0 {
			if f, err := os.Open(path); err == nil {
				f.Close()
				t.Skip("run without permission override to exercise access denial")
			}
		}
		status = ""
		c.tailFile(path, "secure")
		if status != step.want {
			t.Fatalf("mode %o: got %q, want %q", step.mode, status, step.want)
		}
	}
}
