package logcollect

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

// TestLogCollectionConservationUnderBlockageAndRotation (BKL-034):
// Verifies produced == admitted across delivery blockage/retry (preserving cursor
// without silent loss or duplicate source_event_id) and explicit rotation_gap_possible
// reporting upon log truncation/rotation.
func TestLogCollectionConservationUnderBlockageAndRotation(t *testing.T) {
	workDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "auth.log")

	var lines []string
	for i := 1; i <= 5; i++ {
		lines = append(lines, fmt.Sprintf("Dec 19 23:00:0%d host sshd[100%d]: Accepted publickey for ops from 192.0.2.10", i, i))
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	admit := false
	admitted := map[string]string{}
	notices := []string{}
	statuses := []string{}

	c := New(workDir, slog.New(slog.NewTextHandler(io.Discard, nil)), func(source string, batch []*pb.LogLine) bool {
		if !admit {
			return false
		}
		for _, l := range batch {
			if l.GetFields()["record_kind"] == "collection_status" {
				notices = append(notices, l.GetFields()["status"])
				continue
			}
			id := l.GetFields()["source_event_id"]
			if id == "" {
				t.Errorf("missing source_event_id on line %q", l.GetContent())
			}
			if _, duplicate := admitted[id]; duplicate {
				t.Errorf("source event %s admitted more than once", id)
			}
			admitted[id] = l.GetContent()
		}
		return true
	})
	c.SetStatusHandler(func(source, path, status string) {
		statuses = append(statuses, status)
	})

	// 1. Delivery blocked: cursor must not advance and status must report delivery_blocked.
	c.tailFile(logPath, "auth")
	if len(admitted) != 0 {
		t.Fatalf("expected 0 admitted while blocked, got %d", len(admitted))
	}
	if len(statuses) == 0 || statuses[len(statuses)-1] != "delivery_blocked" {
		t.Fatalf("expected delivery_blocked status, got %v", statuses)
	}

	// 2. Delivery recovers: all 5 original lines are admitted with unique source_event_id.
	admit = true
	c.tailFile(logPath, "auth")
	if len(admitted) != 5 {
		t.Fatalf("expected exact 5 admitted lines after recovery, got %d", len(admitted))
	}

	// 3. Re-poll with no new data produces zero duplicates.
	c.tailFile(logPath, "auth")
	if len(admitted) != 5 {
		t.Fatalf("re-poll produced duplicate lines: got %d", len(admitted))
	}

	// 4. Truncate/rotate file with 2 fresh lines: explicit rotation_gap_possible notice emitted + 2 new lines admitted.
	rotated := "Dec 19 23:01:01 host sshd[2001]: Failed password for root from 192.0.2.20\n" +
		"Dec 19 23:01:02 host sshd[2002]: Failed password for root from 192.0.2.20\n"
	if err := os.WriteFile(logPath, []byte(rotated), 0600); err != nil {
		t.Fatal(err)
	}
	c.tailFile(logPath, "auth")
	if len(admitted) != 7 {
		t.Fatalf("expected 7 total admitted lines (5 pre-rotation + 2 post-rotation), got %d", len(admitted))
	}
	foundGap := false
	for _, n := range notices {
		if n == "rotation_gap_possible" {
			foundGap = true
			break
		}
	}
	if !foundGap {
		t.Fatalf("expected rotation_gap_possible notice on truncation/rotation, got notices=%v", notices)
	}
}
