package comm

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/guard"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestHeartbeatAndDiagnosticReportProtectionStatusAndApplyFailure(t *testing.T) {
	workDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	enabled := true
	cfg := &config.Config{
		ServerAddr: "127.0.0.1:0",
		Decoy:      config.DecoyConfig{Enabled: &enabled, Response: "alert_only", Dirs: []string{t.TempDir()}, CountPerDir: 1},
	}
	cfg.Decoy.Normalize()
	client, err := NewProtected(cfg, workDir, logger, nil)
	if err != nil {
		t.Fatalf("NewProtected failed: %v", err)
	}
	client.grd = guard.New(&cfg.Decoy, nil, workDir, logger, nil)

	goodPolicy := `{"decoy":{"enabled":true,"response":"alert_only","dirs":["` + strings.ReplaceAll(t.TempDir(), `\`, `\\`) + `"],"count_per_dir":1},"process_rules":[{"id":"PR-0001","name":"miner","enabled":true,"severity":4,"match":{"exe_regex":"xmrig"},"actions":["kill","alert"]},{"id":"PR-0004","name":"shell-alert","enabled":true,"severity":2,"match":{"exe_regex":"bash"},"actions":["alert"]}],"file_rules":[{"id":"PR-0002","enabled":true,"match":{"platforms":["` + runtime.GOOS + `"],"paths":["` + strings.ReplaceAll(filepath.Join(workDir, "target.conf"), `\`, `\\`) + `"]},"actions":["restore"]}]}`
	acks := client.executeCommand(&pb.Command{
		CmdId: "cmd-good-policy",
		Payload: &pb.Command_PolicySync{PolicySync: &pb.CmdPolicySync{
			PolicyVersion: "v7",
			PolicyJson:    goodPolicy,
		}},
	}, nil, context.Background())
	if len(acks) != 2 || acks[1].GetStage() != pb.RptAck_DONE {
		t.Fatalf("expected DONE ack, got %+v", acks)
	}

	hb := client.buildHeartbeat().GetHeartbeat()
	if hb.GetProtectionStatusContract() != 1 {
		t.Fatalf("expected protection_status_contract=1, got %d", hb.GetProtectionStatusContract())
	}
	if len(hb.GetProtectionStatus()) == 0 || len(hb.GetProtectionStatus()) > 8192 {
		t.Fatalf("unexpected protection_status length: %d", len(hb.GetProtectionStatus()))
	}
	var snap guard.ProtectionStatusSnapshot
	if err := json.Unmarshal([]byte(hb.GetProtectionStatus()), &snap); err != nil {
		t.Fatalf("invalid protection_status JSON: %v", err)
	}
	if snap.PolicyVersion != "v7" || snap.ApplyState != "applied" || snap.ApplyVersion != "v7" || snap.ApplyError != "" {
		t.Fatalf("unexpected applied snapshot: %+v", snap)
	}
	if snap.Engines["process"].Action != "kill" ||
		snap.Engines["process"].RuleActions["PR-0001"] != "kill" ||
		snap.Engines["process"].RuleActions["PR-0004"] != "alert_only" {
		t.Fatalf("expected independent process rule_actions in heartbeat, got %+v", snap.Engines["process"])
	}
	if snap.Engines["file_tamper"].State != "ready" || snap.Engines["file_tamper"].Action != "restore" {
		t.Fatalf("expected file_tamper ready/restore, got %+v", snap.Engines["file_tamper"])
	}

	// Now push an invalid policy v8 and verify apply_state=failed while policy_version stays v7.
	badPolicy := `{"login_rules":[{"id":"PR-0003","match":{"failure_threshold":1}}]}`
	failAcks := client.executeCommand(&pb.Command{
		CmdId: "cmd-bad-policy",
		Payload: &pb.Command_PolicySync{PolicySync: &pb.CmdPolicySync{
			PolicyVersion: "v8",
			PolicyJson:    badPolicy,
		}},
	}, nil, context.Background())
	if len(failAcks) != 2 || failAcks[1].GetStage() != pb.RptAck_FAILED {
		t.Fatalf("expected FAILED ack, got %+v", failAcks)
	}

	hbFail := client.buildHeartbeat().GetHeartbeat()
	var failSnap guard.ProtectionStatusSnapshot
	if err := json.Unmarshal([]byte(hbFail.GetProtectionStatus()), &failSnap); err != nil {
		t.Fatalf("invalid failed protection_status JSON: %v", err)
	}
	if failSnap.PolicyVersion != "v7" || failSnap.ApplyState != "failed" || failSnap.ApplyVersion != "v8" || failSnap.ApplyError == "" {
		t.Fatalf("unexpected failed snapshot: %+v", failSnap)
	}
	if len(failSnap.ApplyError) > 128 {
		t.Fatalf("apply_error exceeded 128 bytes: %d", len(failSnap.ApplyError))
	}

	zipBytes, err := client.diagnosticZIP("req-bkl010")
	if err != nil {
		t.Fatalf("diagnosticZIP failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name != "runtime.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		var runtimePayload map[string]any
		if err := json.Unmarshal(raw, &runtimePayload); err != nil {
			t.Fatal(err)
		}
		ps, ok := runtimePayload["protectionStatus"].(map[string]any)
		if !ok || ps["apply_state"] != "failed" || ps["apply_version"] != "v8" || ps["policy_version"] != "v7" {
			t.Fatalf("unexpected diagnosticZIP protectionStatus: %+v", runtimePayload["protectionStatus"])
		}
		return
	}
	t.Fatal("runtime.json missing from diagnosticZIP")
}

func TestProtectionStatusJSONTrimsOversizedRuleMapsCleanly(t *testing.T) {
	workDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	enabled := true
	cfg := &config.Config{
		ServerAddr: "127.0.0.1:0",
		Decoy:      config.DecoyConfig{Enabled: &enabled, Response: "alert_only", Dirs: []string{t.TempDir()}, CountPerDir: 1},
	}
	cfg.Decoy.Normalize()
	client, err := NewProtected(cfg, workDir, logger, nil)
	if err != nil {
		t.Fatalf("NewProtected failed: %v", err)
	}
	procRules := make([]config.ProcessRule, 0, 120)
	for i := range 120 {
		act := "alert"
		if i%2 == 0 {
			act = "kill"
		}
		procRules = append(procRules, config.ProcessRule{
			ID:       "PR-" + strings.Repeat("X", 55) + string(rune('A'+i/26)) + string(rune('A'+i%26)),
			Enabled:  true,
			Severity: 3,
			Match:    config.ProcessMatch{ExeRegex: "proc"},
			Actions:  []string{act},
		})
	}
	client.grd = guard.New(&cfg.Decoy, procRules, workDir, logger, nil)
	fullRaw, err := json.Marshal(client.grd.ProtectionStatus())
	if err != nil {
		t.Fatalf("marshal full protection status failed: %v", err)
	}
	if len(fullRaw) <= 8192 {
		t.Fatalf("test fixture expected oversized full payload > 8192 bytes, got %d", len(fullRaw))
	}

	raw := client.protectionStatusJSON()
	if raw == "{}" || len(raw) > 8192 {
		t.Fatalf("expected trimmed non-empty protectionStatus JSON <= 8192, len=%d raw=%s", len(raw), raw)
	}
	var snap guard.ProtectionStatusSnapshot
	if err := json.Unmarshal([]byte(raw), &snap); err != nil {
		t.Fatalf("invalid trimmed protectionStatus JSON: %v", err)
	}
	proc := snap.Engines["process"]
	if proc.Action != "kill" || len(proc.ActiveRuleIDs) != 8 || len(proc.RuleActions) != 8 {
		t.Fatalf("expected aligned 8 trimmed ActiveRuleIDs and RuleActions, got %+v", proc)
	}
}
