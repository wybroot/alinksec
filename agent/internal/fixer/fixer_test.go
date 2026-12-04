package fixer

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func quietFixerLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestConfigFixEnforcesDispatchDeadlineBeforeTouch(t *testing.T) {
	oldNow := nowUnixMilli
	t.Cleanup(func() { nowUnixMilli = oldNow })
	fixedNow := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).UnixMilli()
	nowUnixMilli = func() int64 { return fixedNow }

	workDir := t.TempDir()
	target := filepath.Join(workDir, "sshd_config")
	if err := os.WriteFile(target, []byte("PermitRootLogin yes\n"), 0600); err != nil {
		t.Fatal(err)
	}

	makeFix := func(deadlineMS int64) []*pb.FixItem {
		checkBytes, _ := json.Marshal(map[string]any{
			"type":     "file_line",
			"target":   target,
			"operator": "contains",
			"expected": "PermitRootLogin no",
		})
		payloadBytes, _ := json.Marshal(FixSpec{
			Risk: "auto",
			Steps: []Step{{
				Action:   "file_line_ensure",
				Path:     target,
				Line:     "PermitRootLogin no",
				Position: "replace_regex",
				Pattern:  `^PermitRootLogin\s+`,
			}},
			Check:              string(checkBytes),
			DispatchDeadlineMS: deadlineMS,
		})
		return []*pb.FixItem{{
			RefId:   "1",
			Type:    pb.FixItem_CONFIG,
			Payload: string(payloadBytes),
		}}
	}

	t.Run("missing_deadline_refuses_without_modifying_target", func(t *testing.T) {
		res := Run("10", makeFix(0), workDir, quietFixerLogger())
		if len(res.GetResults()) != 1 || res.GetResults()[0].GetSuccess() || res.GetResults()[0].GetRolledBack() {
			t.Fatalf("expected clean failure without rollback for missing deadline: %+v", res)
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "PermitRootLogin yes\n" {
			t.Fatalf("target modified on missing deadline: err=%v body=%q", err, string(got))
		}
	})

	t.Run("expired_deadline_refuses_without_modifying_target", func(t *testing.T) {
		res := Run("11", makeFix(fixedNow), workDir, quietFixerLogger())
		if len(res.GetResults()) != 1 || res.GetResults()[0].GetSuccess() || res.GetResults()[0].GetRolledBack() {
			t.Fatalf("expected clean failure at exact deadline: %+v", res)
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "PermitRootLogin yes\n" {
			t.Fatalf("target modified on expired deadline: err=%v body=%q", err, string(got))
		}
	})

	t.Run("valid_future_deadline_applies_and_verifies", func(t *testing.T) {
		res := Run("12", makeFix(fixedNow+60_000), workDir, quietFixerLogger())
		if len(res.GetResults()) != 1 || !res.GetResults()[0].GetSuccess() || !res.GetResults()[0].GetVerified() {
			t.Fatalf("expected valid in-window config fix to pass and verify: %+v", res)
		}
		got, err := os.ReadFile(target)
		if err != nil || string(got) != "PermitRootLogin no\n" {
			t.Fatalf("unexpected target content after valid fix: err=%v body=%q", err, string(got))
		}
	})
}
