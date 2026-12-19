package guard

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alinksec/alinksec-agent/internal/config"
)

// TestCrossPlatformFileTamperEffectivenessMatrix (BKL-009 / BKL-050):
// Verifies content tampering, deletion, atomic replacement, restore integrity,
// and alert-only mode across both Linux and Windows without leaking file contents.
func TestCrossPlatformFileTamperEffectivenessMatrix(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, scenario := range []string{"content_modify", "file_delete", "atomic_replace"} {
		t.Run(scenario, func(t *testing.T) {
			work := t.TempDir()
			dir := t.TempDir()
			target := filepath.Join(dir, "critical.conf")
			const original = "SECRET_BASELINE_CONTENT=1\n"
			if err := os.WriteFile(target, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}

			m := newFileMonitor(work, quiet)
			m.update([]config.FileRule{{
				ID:       "BKL-009-RESTORE",
				Name:     "Critical config tamper restore",
				Enabled:  true,
				Severity: 4,
				Match:    config.FileMatch{Paths: []string{target}, MaxFileBytes: 4096},
				Actions:  []string{"alert", "restore"},
			}})
			if ev := m.check(); len(ev) != 0 {
				t.Fatalf("baseline capture should not alert: %v", ev)
			}

			switch scenario {
			case "content_modify":
				if err := os.WriteFile(target, []byte("TAMPERED_DATA=999\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "file_delete":
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			case "atomic_replace":
				tmp := filepath.Join(dir, "critical.conf.tmp")
				if err := os.WriteFile(tmp, []byte("ATOMIC_REPLACE=evil\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tmp, target); err != nil {
					t.Fatal(err)
				}
			}

			events := m.check()
			if len(events) != 1 {
				t.Fatalf("%s: expected 1 tamper event, got %d (%v)", scenario, len(events), events)
			}
			if events[0].GetType() != "file_tamper" {
				t.Fatalf("%s: unexpected event type %q", scenario, events[0].GetType())
			}
			if strings.Contains(events[0].GetDetail(), "SECRET_BASELINE_CONTENT") || strings.Contains(events[0].GetDetail(), "TAMPERED_DATA") {
				t.Fatalf("%s: event detail leaked raw file content: %s", scenario, events[0].GetDetail())
			}
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("%s: target unreadable after restore: %v", scenario, err)
			}
			if string(got) != original {
				t.Fatalf("%s: restore failed: got %q want %q", scenario, string(got), original)
			}
		})
	}

	t.Run("alert_only_preserves_legitimate_maintenance_update", func(t *testing.T) {
		work := t.TempDir()
		target := filepath.Join(t.TempDir(), "maintenance.conf")
		if err := os.WriteFile(target, []byte("version=1\n"), 0600); err != nil {
			t.Fatal(err)
		}
		m := newFileMonitor(work, quiet)
		m.update([]config.FileRule{{
			ID:       "BKL-009-ALERT-ONLY",
			Enabled:  true,
			Severity: 3,
			Match:    config.FileMatch{Paths: []string{target}},
			Actions:  []string{"alert"},
		}})
		m.check()

		if err := os.WriteFile(target, []byte("version=2\n"), 0600); err != nil {
			t.Fatal(err)
		}
		events := m.check()
		if len(events) != 1 || events[0].GetActionTaken() != "alert_only" {
			t.Fatalf("expected alert_only event, got %v", events)
		}
		got, _ := os.ReadFile(target)
		if string(got) != "version=2\n" {
			t.Fatalf("alert-only rule clobbered legitimate maintenance update: %q", string(got))
		}
	})
}
