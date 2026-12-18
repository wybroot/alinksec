//go:build linux

package guard

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/unix"
)

func osSyscallKill(pid int32) error {
	if pid <= 0 {
		return fmt.Errorf("invalid pid %d: must be positive", pid)
	}
	if int(pid) == os.Getpid() {
		return fmt.Errorf("refusing to terminate current agent process pid %d", pid)
	}
	return syscall.Kill(int(pid), syscall.SIGKILL)
}

var (
	pidfdOpenFn       = unix.PidfdOpen
	pidfdSendSignalFn = unix.PidfdSendSignal
	pidfdCloseFn      = unix.Close
)

func osKillVerifiedProcess(p *process.Process, expectedCreateTimeMS int64, expectedExe string) error {
	pid := p.Pid
	if err := validateKillPID(pid); err != nil {
		return err
	}
	fd, err := pidfdOpenFn(int(pid), 0)
	if err != nil {
		if err == unix.ENOSYS {
			return fmt.Errorf("pidfd_unsupported: kernel lacks pidfd_open for race-free process instance termination")
		}
		if err == unix.ESRCH {
			return fmt.Errorf("process_exited: pid %d not found", pid)
		}
		return err
	}
	defer pidfdCloseFn(fd)
	if err := verifyLiveGopsutilProcess(p, expectedCreateTimeMS, expectedExe); err != nil {
		return err
	}
	if err := pidfdSendSignalFn(fd, unix.SIGKILL, nil, 0); err != nil {
		if err == unix.ESRCH {
			return fmt.Errorf("process_exited: pid %d exited before signal", pid)
		}
		return err
	}
	return nil
}

func verifyLiveGopsutilProcess(p *process.Process, expectedCreateTimeMS int64, expectedExe string) error {
	ct, err := p.CreateTime()
	if err != nil || ct <= 0 {
		return fmt.Errorf("process_identity_unverifiable: %v", err)
	}
	if ct != expectedCreateTimeMS {
		return fmt.Errorf("process_instance_mismatch: expected create_time_ms=%d got=%d", expectedCreateTimeMS, ct)
	}
	if strings.TrimSpace(expectedExe) != "" {
		actualExe, err := p.Exe()
		if err != nil || strings.TrimSpace(actualExe) == "" {
			return fmt.Errorf("process_exe_unverifiable: %v", err)
		}
		if !SameExecutablePath(expectedExe, actualExe) {
			return fmt.Errorf("process_exe_mismatch: expected %q got %q", expectedExe, actualExe)
		}
	}
	return nil
}
