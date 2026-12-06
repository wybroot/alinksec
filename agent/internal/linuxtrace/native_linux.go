//go:build linux

package linuxtrace

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	fanWatchMask = unix.FAN_MODIFY |
		unix.FAN_CLOSE_WRITE |
		unix.FAN_MOVED_FROM |
		unix.FAN_MOVED_TO |
		unix.FAN_CREATE |
		unix.FAN_DELETE |
		unix.FAN_ONDIR |
		unix.FAN_EVENT_ON_CHILD
)

type nativeCollector struct {
	monitor *Monitor

	mu         sync.Mutex
	fanFd      int
	wakeFd     int
	dirHandles map[string]string // handleKey -> canonical directory path
	watched    map[string]bool   // canonical directory path -> true
	done       chan struct{}
	lastErr    string

	eventsSeen atomic.Uint64
	overflows  atomic.Uint64
	nopidfd    atomic.Uint64
	dirMarks   atomic.Uint64
}

func newNative(m *Monitor, _ string) native {
	return &nativeCollector{
		monitor:    m,
		fanFd:      -1,
		wakeFd:     -1,
		dirHandles: map[string]string{},
		watched:    map[string]bool{},
	}
}

func (n *nativeCollector) counters() map[string]uint64 {
	return map[string]uint64{
		"events":    n.eventsSeen.Load(),
		"overflows": n.overflows.Load(),
		"nopidfd":   n.nopidfd.Load(),
		"dir_marks": n.dirMarks.Load(),
	}
}

func (n *nativeCollector) start() error {
	n.monitor.mu.Lock()
	roots := append([]string(nil), n.monitor.roots...)
	n.monitor.mu.Unlock()
	if len(roots) == 0 {
		return fmt.Errorf("no watched roots")
	}

	fanFd, err := unix.FanotifyInit(
		unix.FAN_CLASS_NOTIF|unix.FAN_NONBLOCK|unix.FAN_CLOEXEC|unix.FAN_REPORT_DFID_NAME|unix.FAN_REPORT_PIDFD,
		unix.O_RDONLY|unix.O_CLOEXEC,
	)
	if err != nil {
		return classifyInitErr(err)
	}
	wakeFd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fanFd)
		return err
	}

	n.mu.Lock()
	n.fanFd = fanFd
	n.wakeFd = wakeFd
	n.dirHandles = map[string]string{}
	n.watched = map[string]bool{}
	n.lastErr = ""
	n.done = make(chan struct{})
	n.mu.Unlock()

	for _, root := range roots {
		if err := n.markTree(root); err != nil {
			_ = n.close()
			return err
		}
	}

	done := n.done
	go n.readLoop(fanFd, wakeFd, done)
	return nil
}

func (n *nativeCollector) check() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lastErr != "" {
		return errors.New(n.lastErr)
	}
	if n.fanFd < 0 {
		return fmt.Errorf("fanotify_not_running")
	}
	return nil
}

func (n *nativeCollector) close() error {
	n.mu.Lock()
	fanFd := n.fanFd
	wakeFd := n.wakeFd
	done := n.done
	n.fanFd = -1
	n.wakeFd = -1
	n.done = nil
	n.dirHandles = map[string]string{}
	n.watched = map[string]bool{}
	n.mu.Unlock()

	if wakeFd >= 0 {
		var one [8]byte
		one[0] = 1
		_, _ = unix.Write(wakeFd, one[:])
	}
	if done != nil {
		<-done
	}
	var closeErr error
	if wakeFd >= 0 {
		if err := unix.Close(wakeFd); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	if fanFd >= 0 {
		if err := unix.Close(fanFd); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	return closeErr
}

func (n *nativeCollector) markTree(root string) error {
	info, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("unsupported_path")
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		return n.markDir(p)
	})
}

func (n *nativeCollector) markDir(dirPath string) error {
	dirPath = cleanPosixPath(dirPath)
	n.mu.Lock()
	if n.watched[dirPath] {
		n.mu.Unlock()
		return nil
	}
	if len(n.watched) >= maxWatchedDirs {
		n.mu.Unlock()
		return fmt.Errorf("dir_capacity_exceeded")
	}
	fanFd := n.fanFd
	n.mu.Unlock()

	if fanFd < 0 {
		return fmt.Errorf("fanotify_closed")
	}

	var st unix.Statfs_t
	if err := unix.Statfs(dirPath, &st); err != nil {
		return err
	}
	fh, _, err := unix.NameToHandleAt(unix.AT_FDCWD, dirPath, 0)
	if err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			return fmt.Errorf("unsupported_filesystem")
		}
		return err
	}
	if err := unix.FanotifyMark(
		fanFd,
		unix.FAN_MARK_ADD|unix.FAN_MARK_ONLYDIR|unix.FAN_MARK_DONT_FOLLOW,
		fanWatchMask,
		unix.AT_FDCWD,
		dirPath,
	); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ENOTSUP) {
			return fmt.Errorf("unsupported_filesystem")
		}
		return err
	}

	key := dirHandleKey(st.Fsid.Val, fh.Type(), fh.Bytes())
	n.mu.Lock()
	if len(n.watched) >= maxWatchedDirs {
		n.mu.Unlock()
		return fmt.Errorf("dir_capacity_exceeded")
	}
	n.watched[dirPath] = true
	n.dirHandles[key] = dirPath
	n.dirMarks.Store(uint64(len(n.watched)))
	n.mu.Unlock()
	return nil
}

func (n *nativeCollector) readLoop(fanFd, wakeFd int, done chan struct{}) {
	defer close(done)
	buf := make([]byte, 64*1024)
	fds := []unix.PollFd{
		{Fd: int32(fanFd), Events: unix.POLLIN},
		{Fd: int32(wakeFd), Events: unix.POLLIN},
	}
	for {
		fds[0].Revents = 0
		fds[1].Revents = 0
		_, err := unix.Poll(fds, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			n.recordLoopFailure("fanotify_poll_failed: " + err.Error())
			return
		}
		if fds[1].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			n.recordLoopFailure("fanotify_fd_closed")
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		for {
			nr, readErr := unix.Read(fanFd, buf)
			if nr > 0 {
				events, parseErr := parseFanotifyBuffer(buf[:nr])
				if parseErr != nil {
					n.recordLoopFailure("fanotify_parse_failed: " + parseErr.Error())
					return
				}
				if !n.handleEvents(events) {
					return
				}
			}
			if readErr != nil {
				if errors.Is(readErr, unix.EAGAIN) || errors.Is(readErr, unix.EWOULDBLOCK) {
					break
				}
				if errors.Is(readErr, unix.EINTR) {
					continue
				}
				n.recordLoopFailure("fanotify_read_failed: " + readErr.Error())
				return
			}
			if nr == 0 {
				break
			}
		}
	}
}

func (n *nativeCollector) recordLoopFailure(reason string) {
	n.mu.Lock()
	n.lastErr = reason
	n.mu.Unlock()
	n.monitor.fail(reason)
}

func (n *nativeCollector) handleEvents(events []parsedFanEvent) bool {
	selfPID := int32(os.Getpid())
	now := time.Now()
	for _, ev := range events {
		func() {
			if ev.FD >= 0 {
				defer func() { _ = unix.Close(int(ev.FD)) }()
			}
			if ev.HasPIDFD && ev.PIDFD >= 0 {
				defer func() { _ = unix.Close(int(ev.PIDFD)) }()
			}

			n.eventsSeen.Add(1)
			if ev.Mask&unix.FAN_Q_OVERFLOW != 0 {
				n.overflows.Add(1)
				n.recordLoopFailure("fanotify_queue_overflow")
				return
			}
			if !ev.HasDFID || ev.Name == "" || ev.Name == "." || ev.Name == ".." {
				return
			}
			key := dirHandleKey(ev.FSID, ev.HandleType, ev.HandleBytes)
			n.mu.Lock()
			dirPath := n.dirHandles[key]
			n.mu.Unlock()
			if dirPath == "" {
				return
			}
			fullPath := path.Join(dirPath, ev.Name)

			if ev.Mask&unix.FAN_ONDIR != 0 {
				if ev.Mask&(unix.FAN_CREATE|unix.FAN_MOVED_TO) != 0 {
					if info, err := os.Lstat(fullPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
						if err := n.markDir(fullPath); err != nil && strings.Contains(err.Error(), "dir_capacity_exceeded") {
							n.recordLoopFailure("dir_capacity_exceeded")
						}
					}
				}
				return
			}

			if ev.PID == selfPID {
				return
			}

			w := Write{
				Path:      fullPath,
				At:        now,
				Operation: fanOperation(ev.Mask),
			}
			switch {
			case ev.PID <= 1:
				if ev.PID > 0 {
					w.Process.PID = uint32(ev.PID)
				}
				w.IdentityError = "protected_system_pid"
			case !ev.HasPIDFD || ev.PIDFD < 0:
				n.nopidfd.Add(1)
				w.Process.PID = uint32(ev.PID)
				w.IdentityError = "writer_exited_or_nopidfd"
			default:
				id, idErr := resolveIdentityWithPIDFD(ev.PID, int(ev.PIDFD))
				w.Process = id
				if idErr != "" {
					w.IdentityError = idErr
				}
			}
			n.monitor.observe(w)
		}()

		n.mu.Lock()
		failed := n.lastErr != ""
		n.mu.Unlock()
		if failed {
			return false
		}
	}
	return true
}

func resolveIdentityWithPIDFD(pid int32, pidfd int) (Identity, string) {
	id := Identity{PID: uint32(pid)}
	if pidfd < 0 || pid <= 1 {
		return id, "writer_identity_unavailable"
	}
	// Verify process liveness via pidfd before and after reading /proc/<pid>
	// so PID reuse during read cannot attach an unrelated process's start time.
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return id, "writer_exited"
	}
	startTime, exe, err := readProcIdentity(pid)
	if err != nil {
		return id, "writer_identity_unavailable"
	}
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return id, "writer_exited"
	}
	id.Created = startTime
	id.Image = exe
	return id, ""
}

func readProcIdentity(pid int32) (uint64, string, error) {
	statRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, "", err
	}
	startTime, err := parseProcStatStartTime(string(statRaw))
	if err != nil {
		return 0, "", err
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || strings.TrimSpace(exe) == "" {
		return 0, "", fmt.Errorf("proc exe unavailable: %v", err)
	}
	return startTime, exe, nil
}

// VerifyLiveIdentity opens a kernel pidfd for id.PID and confirms that the
// running process still matches id.Created and id.Image without PID reuse.
func VerifyLiveIdentity(id Identity) (string, error) {
	if id.PID <= 1 || id.PID == uint32(os.Getpid()) || id.Created == 0 || id.Image == "" {
		return "", fmt.Errorf("unsafe process identity")
	}
	if isProtectedSystemExe(id.Image) {
		return "", fmt.Errorf("protected system process refused")
	}
	pidfd, err := unix.PidfdOpen(int(id.PID), 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(pidfd) }()
	if err := matchIdentityOnPIDFD(pidfd, id); err != nil {
		return "", err
	}
	return id.Image, nil
}

// Terminate binds SIGKILL to the exact live kernel pidfd matching id.PID,
// id.Created, and id.Image, refusing protected processes and verifying exit.
func Terminate(id Identity) error {
	if id.PID <= 1 || id.PID == uint32(os.Getpid()) || id.Created == 0 || id.Image == "" {
		return fmt.Errorf("unsafe process identity")
	}
	if isProtectedSystemExe(id.Image) {
		return fmt.Errorf("protected system process refused")
	}
	pidfd, err := unix.PidfdOpen(int(id.PID), 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(pidfd) }()

	if err := matchIdentityOnPIDFD(pidfd, id); err != nil {
		return err
	}
	if err := unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0); err != nil {
		return err
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	deadline := time.Now().Add(1000 * time.Millisecond)
	for {
		remaining := int(time.Until(deadline).Milliseconds())
		if remaining <= 0 {
			return fmt.Errorf("process termination not yet confirmed")
		}
		fds[0].Revents = 0
		n, pollErr := unix.Poll(fds, remaining)
		if pollErr != nil {
			if errors.Is(pollErr, unix.EINTR) {
				continue
			}
			return pollErr
		}
		if n > 0 && fds[0].Revents&(unix.POLLIN|unix.POLLHUP) != 0 {
			return nil
		}
	}
}

func matchIdentityOnPIDFD(pidfd int, expected Identity) error {
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return err
	}
	startTime, exe, err := readProcIdentity(int32(expected.PID))
	if err != nil {
		return err
	}
	if startTime != expected.Created || strings.TrimSuffix(exe, " (deleted)") != strings.TrimSuffix(expected.Image, " (deleted)") {
		return fmt.Errorf("process identity changed")
	}
	if err := unix.PidfdSendSignal(pidfd, 0, nil, 0); err != nil {
		return err
	}
	return nil
}

func dirHandleKey(fsid [2]int32, handleType int32, handleBytes []byte) string {
	return fmt.Sprintf("%d:%d:%d:%s", fsid[0], fsid[1], handleType, hex.EncodeToString(handleBytes))
}

func classifyInitErr(err error) error {
	switch {
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return fmt.Errorf("permission_denied")
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS):
		return fmt.Errorf("unsupported_kernel")
	default:
		return err
	}
}

func canonicalPath(p string) (string, error) {
	return filepath.EvalSymlinks(p)
}
