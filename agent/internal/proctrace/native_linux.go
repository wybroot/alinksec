//go:build linux

package proctrace

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type linuxNative struct{}

func newNative(_ string) nativeRunner { return &linuxNative{} }

func (l *linuxNative) run(ctx context.Context, m *Monitor) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		m.setState("netlink_proc", "fallback_polling", classifyLinuxErr(err))
		<-ctx.Done()
		return
	}
	defer unix.Close(fd)

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	tv := unix.Timeval{Sec: 0, Usec: 250_000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	local := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: cnIdxProc,
		Pid:    uint32(os.Getpid()),
	}
	if err := unix.Bind(fd, local); err != nil {
		m.setState("netlink_proc", "fallback_polling", classifyLinuxErr(err))
		<-ctx.Done()
		return
	}

	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	pid := uint32(os.Getpid())
	if err := unix.Sendto(fd, buildProcConnectorOp(pid, 1, procCnMcastListen), 0, kernel); err != nil {
		m.setState("netlink_proc", "fallback_polling", classifyLinuxErr(err))
		<-ctx.Done()
		return
	}
	defer func() {
		_ = unix.Sendto(fd, buildProcConnectorOp(pid, 2, procCnMcastIgnore), 0, kernel)
	}()

	m.setState("netlink_proc", "event_active", "")
	buf := make([]byte, 8192)
	sawAck := false

	for {
		if ctx.Err() != nil {
			m.setState("netlink_proc", "fallback_polling", "stopped")
			return
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.ENOBUFS) {
				m.recordKernelDrop(1, "netlink_buffer_overflow")
				continue
			}
			m.setState("netlink_proc", "fallback_polling", classifyLinuxErr(err))
			<-ctx.Done()
			return
		}
		if n <= 0 {
			continue
		}
		events, ackErr, isAck := parseProcConnectorPacket(buf[:n], time.Now())
		if isAck && !sawAck {
			sawAck = true
			if ackErr != 0 {
				reason := "netlink_unavailable"
				if ackErr == uint32(unix.EPERM) || ackErr == uint32(unix.EACCES) {
					reason = "permission_denied"
				}
				m.setState("netlink_proc", "fallback_polling", reason)
				<-ctx.Done()
				return
			}
		}
		for _, ev := range events {
			m.emit(ev)
		}
	}
}

func classifyLinuxErr(err error) string {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return "permission_denied"
	}
	return "netlink_unavailable"
}
