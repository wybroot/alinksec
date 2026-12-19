package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestCaptureProcessBinaryIdentityDigestAndFailureBoundaries(t *testing.T) {
	workDir := t.TempDir()
	binDir := t.TempDir()
	samplePath := filepath.Join(binDir, "miner-fixture.bin")
	sampleBytes := []byte("ELF-fixture-payload-for-bkl-004-non-destructive-capture")
	if err := os.WriteFile(samplePath, sampleBytes, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(sampleBytes)
	expectedSHA := hex.EncodeToString(sum[:])
	obs := processObservation{pid: 4242, created: 1734500000123, exe: samplePath}

	// 1. Happy path: verified identity before & after, non-destructive copy, SHA-256 & metadata match.
	checks := 0
	okRes := captureProcessBinarySample(workDir, obs, expectedSHA, 1<<20, func(pid int32, created int64, exe string) error {
		checks++
		if pid != obs.pid || created != obs.created || exe != obs.exe {
			return fmt.Errorf("process_identity_changed")
		}
		return nil
	})
	if okRes.Status != "captured" || okRes.Mode != "non_destructive_copy" || okRes.SHA256 != expectedSHA || okRes.SizeBytes != int64(len(sampleBytes)) || okRes.CaptureID == "" || okRes.EvidenceKey == "" {
		t.Fatalf("unexpected capture result: %+v", okRes)
	}
	if checks != 2 {
		t.Fatalf("expected pre- and post-read identity verification (2 calls), got %d", checks)
	}
	// Original binary must remain untouched on disk (never reuses virus delete semantics).
	origAfter, err := os.ReadFile(samplePath)
	if err != nil || string(origAfter) != string(sampleBytes) {
		t.Fatalf("original binary was mutated or removed: err=%v", err)
	}
	capturedBin, err := os.ReadFile(filepath.Join(workDir, filepath.FromSlash(okRes.EvidenceKey)))
	if err != nil || string(capturedBin) != string(sampleBytes) {
		t.Fatalf("captured binary mismatch: err=%v", err)
	}
	metaRaw, err := os.ReadFile(filepath.Join(workDir, "evidence", processCaptureSubdir, okRes.CaptureID+".json"))
	if err != nil {
		t.Fatalf("missing capture metadata: %v", err)
	}
	var meta map[string]any
	if err := json.Unmarshal(metaRaw, &meta); err != nil || meta["sha256"] != expectedSHA || meta["process_key"] != "4242:1734500000123" {
		t.Fatalf("invalid capture metadata: %s err=%v", string(metaRaw), err)
	}

	// 2. Process exited before capture -> failed, never claims captured.
	exitedRes := captureProcessBinarySample(workDir, obs, expectedSHA, 1<<20, func(int32, int64, string) error {
		return fmt.Errorf("process_exited")
	})
	if exitedRes.Status != "failed" || exitedRes.Reason != "process_exited" || exitedRes.CaptureID != "" {
		t.Fatalf("expected process_exited failure, got %+v", exitedRes)
	}

	// 3. Process exits / PID reused mid-capture (passes pre-check, fails post-check) -> temp cleaned, failed.
	callCount := 0
	midExitRes := captureProcessBinarySample(workDir, obs, expectedSHA, 1<<20, func(int32, int64, string) error {
		callCount++
		if callCount == 2 {
			return fmt.Errorf("process_identity_changed")
		}
		return nil
	})
	if midExitRes.Status != "failed" || midExitRes.Reason != "process_identity_changed" || midExitRes.CaptureID != "" {
		t.Fatalf("expected mid-capture identity failure, got %+v", midExitRes)
	}

	// 4. Digest mismatch (file replaced between forensics & capture) -> failed, temp cleaned.
	mismatchRes := captureProcessBinarySample(workDir, obs, "0000000000000000000000000000000000000000000000000000000000000000", 1<<20, func(int32, int64, string) error {
		return nil
	})
	if mismatchRes.Status != "failed" || mismatchRes.Reason != "digest_mismatch_file_replaced" {
		t.Fatalf("expected digest mismatch failure, got %+v", mismatchRes)
	}

	// 5. File exceeds size limit -> failed, never truncated.
	oversizedRes := captureProcessBinarySample(workDir, obs, "", 16, func(int32, int64, string) error {
		return nil
	})
	if oversizedRes.Status != "failed" || oversizedRes.Reason != "file_too_large" {
		t.Fatalf("expected file_too_large failure, got %+v", oversizedRes)
	}

	// 6. Non-regular file (directory) -> failed.
	dirRes := captureProcessBinarySample(workDir, processObservation{pid: 4242, created: 1734500000123, exe: binDir}, "", 1<<20, func(int32, int64, string) error {
		return nil
	})
	if dirRes.Status != "failed" || dirRes.Reason != "not_regular_file" {
		t.Fatalf("expected not_regular_file failure, got %+v", dirRes)
	}

	// Verify no orphaned temp files remain in process-samples directory.
	entries, err := os.ReadDir(filepath.Join(workDir, "evidence", processCaptureSubdir))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 { // only the single successful .bin + .json pair
		t.Fatalf("expected exactly 2 committed capture files, got %d", len(entries))
	}
}

func TestExitedShortLivedProcessNeverClaimsCaptured(t *testing.T) {
	var events []*pb.RptSecurityEvent
	g := New(
		&config.DecoyConfig{},
		[]config.ProcessRule{{
			ID:       "PR-CAPTURE-1",
			Name:     "Process binary capture rule",
			Enabled:  true,
			Severity: 4,
			Match:    config.ProcessMatch{ExeRegex: `(?i)shortlived-miner`},
			Actions:  []string{"alert", "quarantine"},
		}},
		t.TempDir(),
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		func(ev *pb.RptSecurityEvent) { events = append(events, ev) },
	)

	g.evaluateExitedObservation(processObservation{pid: 9999, exe: "/tmp/shortlived-miner"}, "netlink", 3)
	if len(events) != 1 {
		t.Fatalf("expected 1 security event, got %d", len(events))
	}
	ev := events[0]
	if ev.GetActionTaken() != "alert_only" || len(ev.GetEvidenceKeys()) != 0 {
		t.Fatalf("exited process must stay alert_only with no evidence key: action=%s keys=%v", ev.GetActionTaken(), ev.GetEvidenceKeys())
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(ev.GetDetail()), &detail); err != nil {
		t.Fatal(err)
	}
	bc, ok := detail["binary_capture"].(map[string]any)
	if !ok || bc["status"] != "failed" || bc["reason"] != "process_exited" || bc["mode"] != "non_destructive_copy" {
		t.Fatalf("expected failed process_exited binary_capture detail, got %+v", detail["binary_capture"])
	}
	if st := g.ProcessMonitorStats(); st.CapturesFailed != 1 || st.CapturesSucceeded != 0 {
		t.Fatalf("expected CapturesFailed=1 CapturesSucceeded=0, got %+v", st)
	}
}

func TestBKL004_ExportProcessSampleStrictVerificationAndNonDestructive(t *testing.T) {
	workDir := t.TempDir()
	binDir := t.TempDir()
	samplePath := filepath.Join(binDir, "miner-sample.bin")
	payload := []byte("ELF-harmless-process-binary-fixture-for-evidence-export")
	if err := os.WriteFile(samplePath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	obs := processObservation{pid: 8123, created: 1734500000456, exe: samplePath}
	res := captureProcessBinarySample(workDir, obs, wantHash, 1<<20, func(int32, int64, string) error { return nil })
	if res.Status != "captured" || res.CaptureID == "" {
		t.Fatalf("capture failed: %+v", res)
	}

	got, err := ExportProcessSample(context.Background(), workDir, samplePath, res.CaptureID, wantHash, 1<<20)
	if err != nil {
		t.Fatalf("ExportProcessSample failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("exported bytes mismatch: got %d want %d", len(got), len(payload))
	}
	// Non-destructive: local captured copy must remain intact after export.
	if _, err := os.Stat(filepath.Join(workDir, "evidence", processCaptureSubdir, res.CaptureID+".bin")); err != nil {
		t.Fatalf("local captured binary must remain after export: %v", err)
	}

	// Reject wrong digest, wrong original path, oversized limit, or invalid ID.
	if _, err := ExportProcessSample(context.Background(), workDir, samplePath, res.CaptureID, strings.Repeat("0", 64), 1<<20); err == nil {
		t.Fatal("expected error for mismatched digest")
	}
	if _, err := ExportProcessSample(context.Background(), workDir, filepath.Join(binDir, "other.bin"), res.CaptureID, wantHash, 1<<20); err == nil {
		t.Fatal("expected error for mismatched exe path")
	}
	if _, err := ExportProcessSample(context.Background(), workDir, samplePath, res.CaptureID, wantHash, int64(len(payload)-1)); err == nil {
		t.Fatal("expected error when sample exceeds maxBytes")
	}
	if _, err := ExportProcessSample(context.Background(), workDir, samplePath, "../escape", wantHash, 1<<20); err == nil {
		t.Fatal("expected error for invalid capture ID")
	}
}

func TestBKL043_DecoyResponseRecordsLatencyMetrics(t *testing.T) {
	enabled := true
	g := New(&config.DecoyConfig{Enabled: &enabled}, nil, t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	g.attribFn = func(string, []string, time.Time, map[string]any) (*suspectProc, func() error) {
		return nil, nil
	}
	ev := g.respondWithDetails("decoy_modify", "PR-0010", "勒索诱饵防护", []string{"/tmp/decoy.docx"}, []string{"/tmp/decoy.docx"}, []string{"/tmp/decoy.docx"}, time.Now(), nil)
	if ev == nil {
		t.Fatal("expected decoy response event")
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(ev.GetDetail()), &detail); err != nil {
		t.Fatal(err)
	}
	if _, ok := detail["response_latency_ms"].(float64); !ok {
		t.Fatalf("expected numeric response_latency_ms in detail, got %+v", detail)
	}
	if _, ok := detail["attribution_ms"].(float64); !ok {
		t.Fatalf("expected numeric attribution_ms in detail, got %+v", detail)
	}
}
