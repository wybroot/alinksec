package comm

import (
	"context"
	"runtime"
	"testing"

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
	oldPathKill := killProcessByPath
	oldSelf := currentAgentPID
	t.Cleanup(func() {
		killProcessByPID = oldPIDKill
		killProcessByPath = oldPathKill
		currentAgentPID = oldSelf
	})

	currentAgentPID = func() int32 { return 7777 }

	var pidCalls []int32
	var pathCalls []string
	killProcessByPID = func(pid int32) bool {
		pidCalls = append(pidCalls, pid)
		return true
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
					Action: pb.CmdProtectAction_KILL_PROCESS,
					Target: target,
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
					Action: pb.CmdProtectAction_KILL_PROCESS,
					Target: tc.target,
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
				Action: pb.CmdProtectAction_KILL_PROCESS,
				Target: absPath,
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
