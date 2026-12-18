//go:build linux

package guard

import (
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/unix"
)

func TestOsKillVerifiedProcessFailsClosedOnENOSYS(t *testing.T) {
	oldOpen := pidfdOpenFn
	oldSend := pidfdSendSignalFn
	oldClose := pidfdCloseFn
	t.Cleanup(func() {
		pidfdOpenFn = oldOpen
		pidfdSendSignalFn = oldSend
		pidfdCloseFn = oldClose
	})

	sendCalled := false
	pidfdOpenFn = func(int, int) (int, error) { return -1, unix.ENOSYS }
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error {
		sendCalled = true
		return nil
	}
	pidfdCloseFn = func(int) error { return nil }

	// Choose a non-self positive PID; pidfdOpenFn returns ENOSYS before any signal can occur.
	p := &process.Process{Pid: 999999}
	err := osKillVerifiedProcess(p, 1234567890, "/usr/bin/example")
	if err == nil || !strings.Contains(err.Error(), "pidfd_unsupported") {
		t.Fatalf("expected fail-closed pidfd_unsupported error on ENOSYS, got %v", err)
	}
	if sendCalled {
		t.Fatal("pidfdSendSignalFn must not be called when pidfd_open returns ENOSYS")
	}
}
