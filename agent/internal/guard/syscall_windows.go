//go:build windows

package guard

import (
	"fmt"
	"os"
	"syscall"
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
