//go:build linux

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
	return syscall.Kill(int(pid), syscall.SIGKILL)
}
