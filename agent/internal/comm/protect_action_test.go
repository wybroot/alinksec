package comm

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/guard"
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

func TestExecuteProtectActionManualIPBlockAndUnblock(t *testing.T) {
	oldNow := nowUnixMilli
	t.Cleanup(func() { nowUnixMilli = oldNow })
	fixedNow := int64(1_760_000_000_000)
	nowUnixMilli = func() int64 { return fixedNow }

	var applied []string
	var failApply error
	workDir := t.TempDir()
	c := persistentTestClient(t, workDir)
	c.cfg = &config.Config{ServerAddr: "198.51.100.10:9090"}
	c.manualIPBlocker = guard.NewManualIPBlockerWithApply(func(ip netip.Addr, enabled bool) error {
		if failApply != nil {
			return failApply
		}
		if enabled {
			applied = append(applied, "block:"+ip.String())
		} else {
			applied = append(applied, "unblock:"+ip.String())
		}
		return nil
	}, nil)
	t.Cleanup(func() { _ = c.manualIPBlocker.Close() })

	// 1. Management server IP must be refused.
	mgmtCmd := &pb.Command{
		CmdId: "ip-block-mgmt",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_BLOCK_IP,
				Target:                 "198.51.100.10",
				DurationSec:            600,
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c.handleCommand(mgmtCmd, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "protected_management_ip_refused") {
		t.Fatalf("expected management IP refusal, got %+v", acks)
	}

	// 2. Expired dispatch deadline must be refused.
	expiredCmd := &pb.Command{
		CmdId: "ip-block-expired",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_BLOCK_IP,
				Target:                 "203.0.113.55",
				DurationSec:            600,
				DispatchDeadlineUnixMs: fixedNow,
			},
		},
	}
	if acks := c.handleCommand(expiredCmd, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "ip_block_command_expired") {
		t.Fatalf("expected expired deadline refusal, got %+v", acks)
	}

	// 3. Valid block succeeds, replays DONE across restart without re-applying, then unblock succeeds.
	blockCmd := &pb.Command{
		CmdId: "ip-block-valid",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_BLOCK_IP,
				Target:                 "203.0.113.55",
				DurationSec:            600,
				Reason:                 "manual triage",
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c.handleCommand(blockCmd, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_DONE {
		t.Fatalf("expected block DONE, got %+v", acks)
	}
	if len(applied) != 1 || applied[0] != "block:203.0.113.55" {
		t.Fatalf("unexpected firewall actions: %v", applied)
	}
	if replay := c.handleCommand(blockCmd, nil, context.Background()); len(replay) != 1 || replay[0].Stage != pb.RptAck_DONE || len(applied) != 1 {
		t.Fatalf("expected deduplicated DONE replay, got acks=%+v applied=%v", replay, applied)
	}

	unblockCmd := &pb.Command{
		CmdId: "ip-unblock-valid",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_UNBLOCK_IP,
				Target:                 "203.0.113.55",
				Reason:                 "resolved",
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c.handleCommand(unblockCmd, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_DONE {
		t.Fatalf("expected unblock DONE, got %+v", acks)
	}
	if len(applied) != 2 || applied[1] != "unblock:203.0.113.55" {
		t.Fatalf("unexpected firewall actions after unblock: %v", applied)
	}

	// 4. Firewall failure returns FAILED ACK.
	failApply = errors.New("permission denied")
	failCmd := &pb.Command{
		CmdId: "ip-block-fail",
		Payload: &pb.Command_ProtectAction{
			ProtectAction: &pb.CmdProtectAction{
				Action:                 pb.CmdProtectAction_BLOCK_IP,
				Target:                 "203.0.113.56",
				DurationSec:            600,
				DispatchDeadlineUnixMs: fixedNow + 60_000,
			},
		},
	}
	if acks := c.handleCommand(failCmd, nil, context.Background()); len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || !strings.Contains(acks[1].Message, "firewall_apply_failed") {
		t.Fatalf("expected firewall failure ACK, got %+v", acks)
	}
}
