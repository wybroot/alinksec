package upgrade

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

const agentServiceName = "alinksec-agent"
const watchdogServiceName = "alinksec-agent-upgrade-watchdog"

type serviceManager interface {
	verify(executable string) error
	install(helper, workDir string) error
	remove(helper, workDir string) error
	pid() (int, error)
	stop(string, string) error
	start() error
}

// RunWatchdog runs independently of the service. Remote upgrades retain the old
// helper. Local maintenance uses the verified package for systemd 219 support.
func RunWatchdog(workDir string) error {
	tx, err := loadTransaction(workDir)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return err
	}
	if exe != helperPath(workDir, tx.ID) {
		return fmt.Errorf("watchdog executable does not match pending transaction")
	}
	expected := tx.OldHash
	if tx.local() {
		expected = tx.NewHash
	}
	if err := regularHash(exe, expected); err != nil {
		return err
	}
	err = runWatchdogService(func(ctx context.Context) error { return watch(ctx, workDir, tx.ID, nativeManager{}) })
	// Local transactions have no remote result archive to drive helper cleanup.
	if err == nil && tx.local() {
		if current, e := loadTransaction(workDir); e == nil && current.ID == tx.ID && current.Phase == "finished" {
			os.Remove(exe)
			os.Remove(readyPath(workDir, tx.ID))
			os.Remove(filepath.Dir(exe))
		}
	}
	return err
}

// ExecutionContract is advertised by native services, never by a foreground or
// container process whose supervisor cannot be controlled for rollback.
func ExecutionContract() uint32 {
	exe, err := os.Executable()
	if err != nil {
		return 0
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return 0
	}
	if err := (nativeManager{}).verify(exe); err != nil {
		return 0
	}
	return 1
}
