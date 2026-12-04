//go:build windows

package guard

import (
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/shirou/gopsutil/v3/process"
	"golang.org/x/sys/windows"
)

func osSyscallKill(pid int32) error {
	if pid <= 0 {
		return fmt.Errorf("invalid pid %d: must be positive", pid)
	}
	if int(pid) == os.Getpid() {
		return fmt.Errorf("refusing to terminate current agent process pid %d", pid)
	}
	h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return syscall.TerminateProcess(h, 1)
}

func osKillVerifiedProcess(p *process.Process, expectedCreateTimeMS int64, expectedExe string) error {
	pid := p.Pid
	if err := validateKillPID(pid); err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return fmt.Errorf("process_identity_unverifiable: %w", err)
	}
	if exit.LowDateTime != 0 || exit.HighDateTime != 0 {
		return fmt.Errorf("process_exited: pid %d already terminated", pid)
	}
	actualMS := creation.Nanoseconds() / 1e6
	if actualMS != expectedCreateTimeMS {
		return fmt.Errorf("process_instance_mismatch: expected create_time_ms=%d got=%d", expectedCreateTimeMS, actualMS)
	}
	if strings.TrimSpace(expectedExe) != "" {
		buf := make([]uint16, 32768)
		n := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
			return fmt.Errorf("process_exe_unverifiable: %w", err)
		}
		actualExe := windows.UTF16ToString(buf[:n])
		if !SameExecutablePath(expectedExe, actualExe) {
			return fmt.Errorf("process_exe_mismatch: expected %q got %q", expectedExe, actualExe)
		}
	}
	return windows.TerminateProcess(h, 1)
}
