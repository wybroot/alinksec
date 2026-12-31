package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalOutcomeNotReplayedAsRemoteCommand(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		work, tx, m := seedTransaction(t)
		tx.CommandID = "local-" + tx.ID
		if rollback {
			tx.Deadline = time.Now().Add(-time.Second)
		}
		saveTransaction(t, work, tx)
		ok, err := watchStep(work, tx.ID, m, time.Now())
		if err != nil || !ok {
			t.Fatalf("local watchdog: %v", err)
		}
		var result Outcome
		if err := readJSON(tx.outcomePath(work), &result); err != nil || result.ID != tx.ID || result.Success == rollback || result.RolledBack != rollback {
			t.Fatalf("local result: %v %v", result, err)
		}
		if out, err := Outcomes(work); err != nil || len(out) != 0 {
			t.Fatal("unexpected remote acknowledgement")
		}
		if rollback {
			if err := regularHash(tx.Executable, tx.OldHash); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestSystemd219UpgradeCommands(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	// Exercise the same parser as the original service without modifying any unit.
	for _, value := range []string{"MainPID=321", "321", "MainPID=oops", "Other=321"} {
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte("#!/bin/sh\n[ \"$*\" = 'show --property=MainPID alinksec-agent.service' ] || exit 2\necho diagnostic >&2\necho '"+value+"'\n"), 0700); err != nil {
			t.Fatal(err)
		}
		pid, err := (nativeManager{}).pid()
		if value == "MainPID=321" {
			if err != nil || pid != 321 {
				t.Fatal(pid, err)
			}
		} else if err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestLocalUpdateRejectsLinksAndOtherCA(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := os.WriteFile(a, []byte("CA\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("other CA"), 0600); err != nil {
		t.Fatal(err)
	}
	if sameContents(a, b) || !sameContents(a, a) {
		t.Fatal("CA comparison failed")
	}
	if err := os.Symlink(a, b+"link"); err != nil {
		t.Fatal(err)
	}
	if trustedPath(b+"link", false) == nil {
		t.Fatal("accepted link")
	}
	if err := os.Chmod(b, 0666); err != nil {
		t.Fatal(err)
	}
	if trustedPath(b, false) == nil {
		t.Fatal("accepted writable file")
	}
}

func TestActivationRequiresHelperBeforeReplacement(t *testing.T) {
	work, tx, m := seedTransaction(t)
	tx.Phase = "prepared"
	tx.OldHash = tx.NewHash
	tx.CommandID = "local-" + tx.ID
	saveTransaction(t, work, tx)
	before, _ := fileSHA256(tx.Executable)
	if err := activate(work, tx, refusingManager{m}); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("helper error lost: %v", err)
	}
	if err := regularHash(tx.Executable, before); err != nil {
		t.Fatal(err)
	}
	if Pending(work) {
		t.Fatal("failed setup left pending state")
	}
}

type refusingManager struct{ *fakeManager }

func (refusingManager) install(string, string) error { return os.ErrPermission }
