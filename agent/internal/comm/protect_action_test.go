package comm

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func testNativeAbsolutePath() string {
	if runtime.GOOS == "windows" {
		return `C:\Temp\evil.exe`
	}
	return "/usr/local/bin/evil"
}

func TestExecuteProtectActionKillBoundary(t *testing.T) {
	oldPIDKill := killProcessByPID
	oldInstanceKill := killProcessInstance
	oldPathKill := killProcessByPath
	oldSelf := currentAgentPID
	oldNow := nowUnixMilli
	t.Cleanup(func() {
		killProcessByPID = oldPIDKill
		killProcessInstance = oldInstanceKill
		killProcessByPath = oldPathKill
		currentAgentPID = oldSelf
		nowUnixMilli = oldNow
	})

	currentAgentPID = func() int32 { return 7777 }
	fixedNow := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).UnixMilli()
	nowUnixMilli = func() int64 { return fixedNow }
	futureDeadline := fixedNow + 60_000

	var pidCalls []int32
	var pathCalls []string
	killProcessByPID = func(pid int32) bool {
		pidCalls = append(pidCalls, pid)
		return true
	}
	killProcessInstance = func(pid int32, createTimeMS int64, exe string) error {
		pidCalls = append(pidCalls, pid)
		return nil
	}
	killProcessByPath = func(exe string) int {
		pathCalls = append(pathCalls, exe)
		return 1
	}

	client := persistentTestClient(t, t.TempDir())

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
		"malware.exe",
		"./malware",
		"/",
		`C:\`,
		"7777", // current agent PID
	}

	for i, target := range invalidTargets {
		cmd := &pb.Command{
			CmdId: "rev021-bad-" + string(rune('a'+i)),
			Payload: &pb.Command_ProtectAction{
				ProtectAction: &pb.CmdProtectAction{
					Action:                 pb.CmdProtectAction_KILL_PROCESS,
					Target:                 target,
					ProcessActionContract:  1,
					ProcessCreateTimeMs:    1700000000000,
					DispatchDeadlineUnixMs: futureDeadline,
				},
			},
		}
		acks := client.handleCommand(cmd, nil, context.Background())
		if len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || acks[1].Code != 1 {
			t.Fatalf("target %q acks = %+v, want FAILED code=1", target, acks)
		}
	}
	if len(pidCalls) != 0 || len(pathCalls) != 0 {
		t.Fatalf("invalid/self targets invoked kill handlers: pidCalls=%v pathCalls=%v", pidCalls, pathCalls)
	}

	for idx, tc := range []struct {
		target  string
		wantPID int32
	}{
		{"4242", 4242},
		{"2147483647", 2147483647},
	} {
		cmd := &pb.Command{
			CmdId: "rev021-good-pid-" + string(rune('a'+idx)),
			Payload: &pb.Command_ProtectAction{
				ProtectAction: &pb.CmdProtectAction{
					Action:                 pb.CmdProtectAction_KILL_PROCESS,
					Target:                 tc.target,
					ProcessActionContract:  1,
					ProcessCreateTimeMs:    1700000000000,
					DispatchDeadlineUnixMs: futureDeadline,
				},
			},
		}
		acks := client.handleCommand(cmd, nil, context.Background())
		if len(acks) != 2 || acks[1].Stage != pb.RptAck_DONE || acks[1].Code != 0 {
			t.Fatalf("target %q acks = %+v, want DONE", tc.target, acks)
		}
	}
	if len(pidCalls) != 2 || pidCalls[0] != 4242 || pidCalls[1] != 2147483647 || len(pathCalls) != 0 {
		t.Fatalf("pidCalls=%v pathCalls=%v, want [4242 2147483647] and []", pidCalls, pathCalls)
	}

	absPath := testNativeAbsolutePath()
	pathCmd := &pb.Command{
		CmdId: "rev021-good-path",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_KILL_PROCESS,
				Target:                 absPath,
				ProcessActionContract:  1,
				ProcessExe:             absPath,
				DispatchDeadlineUnixMs: futureDeadline,
			},
		},
	}
	acks := client.handleCommand(pathCmd, nil, context.Background())
	if len(acks) != 2 || acks[1].Stage != pb.RptAck_DONE || acks[1].Code != 0 {
		t.Fatalf("path target %q acks = %+v, want DONE", absPath, acks)
	}
	if len(pathCalls) != 1 || pathCalls[0] != absPath || len(pidCalls) != 2 {
		t.Fatalf("pathCalls=%v pidCalls=%v, want [%q] and [4242 2147483647]", pathCalls, pidCalls, absPath)
	}
}

func TestExecuteProtectActionKillInstanceAndDeadlineContract(t *testing.T) {
	oldInstanceKill := killProcessInstance
	oldNow := nowUnixMilli
	t.Cleanup(func() {
		killProcessInstance = oldInstanceKill
		nowUnixMilli = oldNow
	})

	fixedNow := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).UnixMilli()
	nowUnixMilli = func() int64 { return fixedNow }

	var instanceCalls []int32
	killProcessInstance = func(pid int32, createTimeMS int64, exe string) error {
		instanceCalls = append(instanceCalls, pid)
		if createTimeMS != 1700000001234 {
			return fmt.Errorf("process_instance_mismatch: got %d", createTimeMS)
		}
		return nil
	}

	workDir := t.TempDir()
	c1 := persistentTestClient(t, workDir)

	// 1. Legacy command without process_action_contract=1 fails closed on arrival.
	noContract := &pb.Command{
		CmdId: "rev022-no-contract",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_KILL_PROCESS,
				Target:                 "4242",
				ProcessCreateTimeMs:    1700000001234,
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c1.handleCommand(noContract, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "process_action_contract_required") {
		t.Fatalf("expected contract failure, got %+v", acks)
	}

	// 2. Expired dispatch_deadline_unix_ms fails closed even on first arrival.
	expired := &pb.Command{
		CmdId: "rev022-expired",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_KILL_PROCESS,
				Target:                 "4242",
				ProcessActionContract:  1,
				ProcessCreateTimeMs:    1700000001234,
				DispatchDeadlineUnixMs: fixedNow,
			},
		},
	}
	if acks := c1.handleCommand(expired, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "kill_command_expired") {
		t.Fatalf("expected expiry failure, got %+v", acks)
	}

	// 3. PID target missing process_create_time_ms fails closed.
	missingCT := &pb.Command{
		CmdId: "rev022-no-ct",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_KILL_PROCESS,
				Target:                 "4242",
				ProcessActionContract:  1,
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c1.handleCommand(missingCT, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "process_instance_binding_required") {
		t.Fatalf("expected missing create_time failure, got %+v", acks)
	}
	if len(instanceCalls) != 0 {
		t.Fatalf("killProcessInstance invoked on invalid/expired commands: %v", instanceCalls)
	}

	// 4. Valid instance-bound command succeeds once and replays DONE cleanly across restart even after time passes.
	valid := &pb.Command{
		CmdId: "rev022-valid",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_KILL_PROCESS,
				Target:                 "4242",
				ProcessActionContract:  1,
				ProcessCreateTimeMs:    1700000001234,
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	acks := c1.handleCommand(valid, nil, context.Background())
	if len(acks) != 2 || acks[1].Stage != pb.RptAck_DONE || len(instanceCalls) != 1 {
		t.Fatalf("valid instance kill failed: acks=%+v calls=%v", acks, instanceCalls)
	}

	nowUnixMilli = func() int64 { return fixedNow + 120_000 }
	c2 := persistentTestClient(t, workDir)
	replayed := c2.handleCommand(valid, nil, context.Background())
	if len(replayed) != 1 || replayed[0].Stage != pb.RptAck_DONE || len(instanceCalls) != 1 {
		t.Fatalf("replayed valid kill did not return cached DONE: acks=%+v calls=%v", replayed, instanceCalls)
	}
}
