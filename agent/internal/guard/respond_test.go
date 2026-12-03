package guard

import (
	"errors"
	"math"
	"os"
	"runtime"
	"testing"

	"github.com/shirou/gopsutil/v3/process"
)

type fakeKillableProcess struct {
	pid      int32
	exe      string
	exeErr   error
	children []killableProcess
	childErr error
	killErr  error
	killed   *[]int32
}

func (f *fakeKillableProcess) PID() int32 {
	return f.pid
}

func (f *fakeKillableProcess) Exe() (string, error) {
	return f.exe, f.exeErr
}

func (f *fakeKillableProcess) Children() ([]killableProcess, error) {
	return f.children, f.childErr
}

func (f *fakeKillableProcess) Kill() error {
	if f.killed != nil {
		*f.killed = append(*f.killed, f.pid)
	}
	return f.killErr
}

func nativeTestAbsPath() string {
	if runtime.GOOS == "windows" {
		return `C:\Temp\malware.exe`
	}
	return "/usr/bin/malware"
}

func TestTakeForensicsIncludesProcessLineage(t *testing.T) {
	p, err := process.NewProcess(int32(os.Getpid()))
	if err != nil {
		t.Skipf("current process unavailable: %v", err)
	}
	got := takeForensics(p)
	if got == nil || got.Pid != int32(os.Getpid()) {
		t.Fatalf("forensics = %#v, want current process", got)
	}
	if len(got.Lineage) == 0 || got.Lineage[0].Pid != got.Pid {
		t.Fatalf("lineage = %#v, want current process first", got.Lineage)
	}
	if len(got.Lineage) > 8 {
		t.Fatalf("lineage length = %d, want <= 8", len(got.Lineage))
	}
}

func TestParseKillTargetForOS(t *testing.T) {
	validPIDs := []struct {
		target string
		want   int32
	}{
		{"1", 1},
		{"4242", 4242},
		{" 4242 ", 4242},
		{"2147483647", math.MaxInt32},
	}
	for _, goos := range []string{"linux", "windows"} {
		for _, tc := range validPIDs {
			pid, path, err := ParseKillTargetForOS(tc.target, goos)
			if err != nil || pid != tc.want || path != "" {
				t.Fatalf("ParseKillTargetForOS(%q, %s) = (%d, %q, %v), want (%d, \"\", nil)", tc.target, goos, pid, path, err, tc.want)
			}
		}
	}

	validPaths := []struct {
		goos   string
		target string
		want   string
	}{
		{"linux", "/usr/bin/malware", "/usr/bin/malware"},
		{"linux", " /tmp/evil ", "/tmp/evil"},
		{"windows", `C:\Temp\malware.exe`, `C:\Temp\malware.exe`},
		{"windows", ` C:/Temp/malware.exe `, `C:/Temp/malware.exe`},
		{"windows", `\\server\share\malware.exe`, `\\server\share\malware.exe`},
	}
	for _, tc := range validPaths {
		pid, path, err := ParseKillTargetForOS(tc.target, tc.goos)
		if err != nil || pid != 0 || path != tc.want {
			t.Fatalf("ParseKillTargetForOS(%q, %s) = (%d, %q, %v), want (0, %q, nil)", tc.target, tc.goos, pid, path, err, tc.want)
		}
	}

	invalidTargets := []string{
		"",
		"   ",
		"0",
		"-0",
		"00",
		"0123",
		"-1",
		"-42",
		"-2147483648",
		"-2147483649",
		"2147483648",
		"99999999999999999999",
		"+1",
		"0x10",
		"1.5",
		"123abc",
		"123\n",
		"123\x00",
		"malware.exe",
		"./malware",
		"/",
		"///",
		`C:\`,
		"C:/",
		`\\`,
	}
	for _, goos := range []string{"linux", "windows"} {
		for _, target := range invalidTargets {
			if pid, path, err := ParseKillTargetForOS(target, goos); err == nil {
				t.Fatalf("ParseKillTargetForOS(%q, %s) succeeded (%d, %q), want error", target, goos, pid, path)
			}
		}
		// Cross-OS path must also be rejected on the other OS.
		if goos == "linux" {
			if _, _, err := ParseKillTargetForOS(`C:\Temp\malware.exe`, goos); err == nil {
				t.Fatalf("linux accepted Windows path")
			}
		} else {
			if _, _, err := ParseKillTargetForOS("/usr/bin/malware", goos); err == nil {
				t.Fatalf("windows accepted POSIX path")
			}
		}
	}
}

func TestSyscallKillRejectsNonPositiveAndSelfPID(t *testing.T) {
	oldRaw := rawSyscallKill
	oldSelf := currentPIDFn
	t.Cleanup(func() {
		rawSyscallKill = oldRaw
		currentPIDFn = oldSelf
	})

	var calls []int32
	rawSyscallKill = func(pid int32) error {
		calls = append(calls, pid)
		return nil
	}
	currentPIDFn = func() int32 { return 7777 }

	for _, bad := range []int32{0, -1, -42, math.MinInt32, 7777} {
		if err := syscallKill(bad); err == nil {
			t.Fatalf("syscallKill(%d) succeeded, want error", bad)
		}
	}
	if len(calls) != 0 {
		t.Fatalf("rawSyscallKill called for invalid PIDs: %v", calls)
	}

	for _, good := range []int32{4242, math.MaxInt32} {
		if err := syscallKill(good); err != nil {
			t.Fatalf("syscallKill(%d) err = %v", good, err)
		}
	}
	if len(calls) != 2 || calls[0] != 4242 || calls[1] != math.MaxInt32 {
		t.Fatalf("rawSyscallKill calls = %v, want [4242, 2147483647]", calls)
	}
}

func TestKillProcessRejectsInvalidAndFailsSafelyWithoutRawFallback(t *testing.T) {
	oldLookup := lookupProcess
	oldRaw := rawSyscallKill
	oldSelf := currentPIDFn
	t.Cleanup(func() {
		lookupProcess = oldLookup
		rawSyscallKill = oldRaw
		currentPIDFn = oldSelf
	})

	currentPIDFn = func() int32 { return 8888 }
	var rawCalls []int32
	rawSyscallKill = func(pid int32) error {
		rawCalls = append(rawCalls, pid)
		return nil
	}
	var lookupCalls []int32
	lookupProcess = func(pid int32) (killableProcess, error) {
		lookupCalls = append(lookupCalls, pid)
		return nil, errors.New("lookup failed")
	}

	for _, bad := range []int32{0, -1, -42, math.MinInt32, 8888} {
		if KillProcess(bad) {
			t.Fatalf("KillProcess(%d) = true, want false", bad)
		}
	}
	if len(lookupCalls) != 0 || len(rawCalls) != 0 {
		t.Fatalf("unexpected calls for invalid PIDs: lookup=%v raw=%v", lookupCalls, rawCalls)
	}

	// Lookup failures (generic error, permission error, exited process) must never fall back to raw syscallKill.
	lookupErrors := []error{
		errors.New("generic lookup error"),
		os.ErrPermission,
		process.ErrorProcessNotRunning,
	}
	for _, lerr := range lookupErrors {
		lookupProcess = func(pid int32) (killableProcess, error) {
			lookupCalls = append(lookupCalls, pid)
			return nil, lerr
		}
		if KillProcess(4242) {
			t.Fatalf("KillProcess(4242) with lookup error %v = true, want false", lerr)
		}
	}
	if len(rawCalls) != 0 {
		t.Fatalf("rawSyscallKill must not be called on lookup failure, got %v", rawCalls)
	}

	// Valid process tree kills valid children first, skips invalid/self children, and terminates target.
	var killed []int32
	lookupProcess = func(pid int32) (killableProcess, error) {
		return &fakeKillableProcess{
			pid:    pid,
			killed: &killed,
			children: []killableProcess{
				&fakeKillableProcess{pid: 0, killed: &killed},
				&fakeKillableProcess{pid: -1, killed: &killed},
				&fakeKillableProcess{pid: 8888, killed: &killed},
				&fakeKillableProcess{pid: 5001, killed: &killed},
			},
		}, nil
	}
	if !KillProcess(5000) {
		t.Fatalf("KillProcess(5000) = false, want true")
	}
	if len(killed) != 2 || killed[0] != 5001 || killed[1] != 5000 {
		t.Fatalf("killed order = %v, want [5001 5000]", killed)
	}

	// Permission failure during Kill() returns false without raw syscall fallback.
	lookupProcess = func(pid int32) (killableProcess, error) {
		return &fakeKillableProcess{pid: pid, killErr: os.ErrPermission}, nil
	}
	if KillProcess(5002) {
		t.Fatalf("KillProcess(5002) with Kill() permission error = true, want false")
	}
	if len(rawCalls) != 0 {
		t.Fatalf("rawSyscallKill must not be called on Kill() error, got %v", rawCalls)
	}
}

func TestKillByPathRejectsInvalidTargetsAndProtectsSelfAndNonPositivePIDs(t *testing.T) {
	oldList := listProcesses
	oldSelf := currentPIDFn
	t.Cleanup(func() {
		listProcesses = oldList
		currentPIDFn = oldSelf
	})

	currentPIDFn = func() int32 { return 9999 }
	listCalls := 0
	listProcesses = func() ([]killableProcess, error) {
		listCalls++
		return nil, nil
	}

	for _, bad := range []string{"", "0", "-1", "2147483648", "123abc", "malware.exe", "./malware", "/", `C:\`} {
		if n := KillByPath(bad); n != 0 {
			t.Fatalf("KillByPath(%q) = %d, want 0", bad, n)
		}
	}
	if listCalls != 0 {
		t.Fatalf("listProcesses called %d times for invalid paths, want 0", listCalls)
	}

	targetPath := nativeTestAbsPath()
	var killed []int32
	listProcesses = func() ([]killableProcess, error) {
		listCalls++
		return []killableProcess{
			&fakeKillableProcess{pid: 0, exe: targetPath, killed: &killed},
			&fakeKillableProcess{pid: -5, exe: targetPath, killed: &killed},
			&fakeKillableProcess{pid: 9999, exe: targetPath, killed: &killed},
			&fakeKillableProcess{pid: 3100, exe: targetPath, killed: &killed},
		}, nil
	}

	if n := KillByPath(targetPath); n != 1 {
		t.Fatalf("KillByPath(%q) = %d, want 1", targetPath, n)
	}
	if len(killed) != 1 || killed[0] != 3100 {
		t.Fatalf("killed = %v, want [3100]", killed)
	}
}
