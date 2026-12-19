package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

const (
	processCaptureMaxFileBytes int64 = 16 << 20
	processCaptureMaxDirBytes  int64 = 24 << 20
	processCaptureMaxFiles           = 32
	processCaptureSubdir             = "process-samples"
)

// ProcessSampleCapture records the exact outcome of a non-destructive,
// identity- and digest-bound process binary capture (BKL-004).
// It never unlinks or modifies the original binary on disk.
type ProcessSampleCapture struct {
	Status         string `json:"status"` // "captured" | "failed"
	CaptureID      string `json:"capture_id,omitempty"`
	Mode           string `json:"mode"` // always "non_destructive_copy"
	ProcessKey     string `json:"process_key"`
	ExePath        string `json:"exe_path,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	SizeBytes      int64  `json:"size_bytes,omitempty"`
	EvidenceKey    string `json:"evidence_key,omitempty"`
	Reason         string `json:"reason,omitempty"`
	CapturedAtUnix int64  `json:"captured_at_unix_ms"`
}

type processIdentityCheckFn func(pid int32, expectedCreate int64, expectedExe string) error

func defaultProcessIdentityCheck(pid int32, expectedCreate int64, expectedExe string) error {
	if pid <= 0 || expectedCreate <= 0 {
		return fmt.Errorf("process_identity_missing")
	}
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("process_exited")
	}
	created, err := p.CreateTime()
	if err != nil {
		return fmt.Errorf("process_exited")
	}
	if created != expectedCreate {
		return fmt.Errorf("process_identity_changed")
	}
	exe, err := p.Exe()
	if err != nil || exe == "" {
		return fmt.Errorf("process_exited")
	}
	if expectedExe != "" && filepath.Clean(exe) != filepath.Clean(expectedExe) {
		return fmt.Errorf("process_identity_changed")
	}
	return nil
}

func (g *Guard) captureProcessBinary(obs processObservation, expectedSHA256 string) ProcessSampleCapture {
	check := g.procIdentityCheck
	if check == nil {
		check = defaultProcessIdentityCheck
	}
	maxFile := g.procCaptureMaxBytes
	if maxFile <= 0 {
		maxFile = processCaptureMaxFileBytes
	}
	return captureProcessBinarySample(g.workDir, obs, expectedSHA256, maxFile, check)
}

func captureProcessBinarySample(
	workDir string,
	obs processObservation,
	expectedSHA256 string,
	maxFileBytes int64,
	verifyIdentity processIdentityCheckFn,
) ProcessSampleCapture {
	nowMs := time.Now().UnixMilli()
	res := ProcessSampleCapture{
		Status:         "failed",
		Mode:           "non_destructive_copy",
		ProcessKey:     fmt.Sprintf("%d:%d", obs.pid, obs.created),
		ExePath:        obs.exe,
		CapturedAtUnix: nowMs,
	}
	if workDir == "" {
		res.Reason = "workdir_unavailable"
		return res
	}
	if obs.pid <= 0 || obs.created <= 0 {
		res.Reason = "process_exited"
		return res
	}
	if strings.TrimSpace(obs.exe) == "" {
		res.Reason = "exe_path_unavailable"
		return res
	}
	if err := verifyIdentity(obs.pid, obs.created, obs.exe); err != nil {
		res.Reason = err.Error()
		return res
	}

	lstatBefore, err := os.Lstat(obs.exe)
	if err != nil {
		if os.IsNotExist(err) {
			res.Reason = "binary_missing"
		} else {
			res.Reason = "binary_stat_failed"
		}
		return res
	}
	if !lstatBefore.Mode().IsRegular() {
		res.Reason = "not_regular_file"
		return res
	}
	if maxFileBytes > 0 && lstatBefore.Size() > maxFileBytes {
		res.Reason = "file_too_large"
		return res
	}

	src, err := os.Open(obs.exe)
	if err != nil {
		res.Reason = "binary_open_failed"
		return res
	}
	defer src.Close()

	fdStat, err := src.Stat()
	if err != nil || !fdStat.Mode().IsRegular() {
		res.Reason = "not_regular_file"
		return res
	}
	if !os.SameFile(lstatBefore, fdStat) {
		res.Reason = "file_replaced"
		return res
	}
	if maxFileBytes > 0 && fdStat.Size() > maxFileBytes {
		res.Reason = "file_too_large"
		return res
	}

	dir := filepath.Join(workDir, "evidence", processCaptureSubdir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		res.Reason = "capture_dir_unavailable"
		return res
	}
	pruneProcessCaptureDir(dir, fdStat.Size()+4096)

	tmpBin, err := os.CreateTemp(dir, ".sample-*")
	if err != nil {
		res.Reason = "capture_temp_create_failed"
		return res
	}
	tmpBinPath := tmpBin.Name()
	cleanupTmp := func() {
		_ = tmpBin.Close()
		_ = os.Remove(tmpBinPath)
	}

	h := sha256.New()
	var reader io.Reader = src
	if maxFileBytes > 0 {
		reader = io.LimitReader(src, maxFileBytes+1)
	}
	written, copyErr := io.Copy(io.MultiWriter(tmpBin, h), reader)
	if copyErr != nil {
		cleanupTmp()
		res.Reason = "binary_read_failed"
		return res
	}
	if maxFileBytes > 0 && written > maxFileBytes {
		cleanupTmp()
		res.Reason = "file_too_large"
		return res
	}
	if err := tmpBin.Sync(); err != nil {
		cleanupTmp()
		res.Reason = "capture_sync_failed"
		return res
	}
	if err := tmpBin.Close(); err != nil {
		_ = os.Remove(tmpBinPath)
		res.Reason = "capture_close_failed"
		return res
	}

	// Post-read integrity checks: verify the original path was not swapped mid-read
	// and the running process identity did not exit or get replaced before capture finished.
	lstatAfter, err := os.Lstat(obs.exe)
	if err != nil || !os.SameFile(fdStat, lstatAfter) || lstatAfter.Size() != written {
		_ = os.Remove(tmpBinPath)
		res.Reason = "file_replaced"
		return res
	}
	if err := verifyIdentity(obs.pid, obs.created, obs.exe); err != nil {
		_ = os.Remove(tmpBinPath)
		res.Reason = err.Error()
		return res
	}

	digest := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(expectedSHA256, digest) {
		_ = os.Remove(tmpBinPath)
		res.Reason = "digest_mismatch_file_replaced"
		return res
	}

	captureID := newCaptureID()
	binName := captureID + ".bin"
	metaName := captureID + ".json"
	binPath := filepath.Join(dir, binName)
	metaPath := filepath.Join(dir, metaName)

	_ = os.Chmod(tmpBinPath, 0600)
	if err := os.Rename(tmpBinPath, binPath); err != nil {
		_ = os.Remove(tmpBinPath)
		res.Reason = "capture_commit_failed"
		return res
	}

	meta := map[string]any{
		"capture_id":          captureID,
		"mode":                "non_destructive_copy",
		"process_key":         res.ProcessKey,
		"pid":                 obs.pid,
		"create_time_ms":      obs.created,
		"exe_path":            obs.exe,
		"sha256":              digest,
		"size_bytes":          written,
		"captured_at_unix_ms": nowMs,
	}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	if err := writeCaptureMetadata(dir, metaPath, metaBytes); err != nil {
		_ = os.Remove(binPath)
		res.Reason = "capture_metadata_failed"
		return res
	}

	res.Status = "captured"
	res.CaptureID = captureID
	res.SHA256 = digest
	res.SizeBytes = written
	res.EvidenceKey = filepath.ToSlash(filepath.Join("evidence", processCaptureSubdir, binName))
	res.Reason = ""
	return res
}

func newCaptureID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func writeCaptureMetadata(dir, metaPath string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".meta-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(tmpPath, 0600)
	if err := os.Rename(tmpPath, metaPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func pruneProcessCaptureDir(dir string, incomingBytes int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type pair struct {
		id    string
		mtime time.Time
		size  int64
	}
	byID := map[string]*pair{}
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		name := entry.Name()
		id := strings.TrimSuffix(strings.TrimSuffix(name, ".bin"), ".json")
		p := byID[id]
		if p == nil {
			p = &pair{id: id, mtime: info.ModTime()}
			byID[id] = p
		}
		if info.ModTime().Before(p.mtime) {
			p.mtime = info.ModTime()
		}
		p.size += info.Size()
		total += info.Size()
	}
	pairs := make([]*pair, 0, len(byID))
	for _, p := range byID {
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].mtime.Before(pairs[j].mtime) })
	for len(pairs) > 0 && (len(pairs) >= processCaptureMaxFiles || total+incomingBytes > processCaptureMaxDirBytes) {
		oldest := pairs[0]
		pairs = pairs[1:]
		_ = os.Remove(filepath.Join(dir, oldest.id+".bin"))
		_ = os.Remove(filepath.Join(dir, oldest.id+".json"))
		total -= oldest.size
	}
}

var (
	processCaptureIDRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	processCaptureSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type processCaptureMetadata struct {
	CaptureID string `json:"capture_id"`
	ExePath   string `json:"exe_path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// ExportProcessSample reads a previously captured non-destructive process binary
// sample from <workDir>/evidence/process-samples after strictly verifying its
// capture ID, original executable path, regular-file identity, size limit, and
// SHA-256 digest. It never mutates or deletes the local captured copy.
func ExportProcessSample(ctx context.Context, workDir, expectedPath, captureID, expectedSHA256 string, maxBytes int64) ([]byte, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if strings.TrimSpace(workDir) == "" || maxBytes <= 0 || strings.TrimSpace(expectedPath) == "" {
		return nil, fmt.Errorf("invalid_process_sample_request")
	}
	captureID = strings.ToLower(strings.TrimSpace(captureID))
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !processCaptureIDRe.MatchString(captureID) || !processCaptureSHA256Re.MatchString(expectedSHA256) {
		return nil, fmt.Errorf("invalid_process_sample_identity")
	}

	dir := filepath.Join(workDir, "evidence", processCaptureSubdir)
	metaPath := filepath.Join(dir, captureID+".json")
	binPath := filepath.Join(dir, captureID+".bin")

	metaStat, err := os.Lstat(metaPath)
	if err != nil || !metaStat.Mode().IsRegular() || metaStat.Size() <= 0 || metaStat.Size() > 16<<10 {
		return nil, fmt.Errorf("process_sample_metadata_unavailable")
	}
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("process_sample_metadata_read_failed")
	}
	var meta processCaptureMetadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return nil, fmt.Errorf("process_sample_metadata_corrupt")
	}
	if !strings.EqualFold(meta.CaptureID, captureID) ||
		!strings.EqualFold(meta.SHA256, expectedSHA256) ||
		filepath.Clean(meta.ExePath) != filepath.Clean(expectedPath) {
		return nil, fmt.Errorf("process_sample_identity_mismatch")
	}

	lstatBefore, err := os.Lstat(binPath)
	if err != nil || !lstatBefore.Mode().IsRegular() {
		return nil, fmt.Errorf("process_sample_unavailable")
	}
	if lstatBefore.Size() > maxBytes {
		return nil, fmt.Errorf("process_sample_exceeds_limit")
	}
	f, err := os.Open(binPath)
	if err != nil {
		return nil, fmt.Errorf("process_sample_open_failed")
	}
	defer f.Close()

	fdStat, err := f.Stat()
	if err != nil || !fdStat.Mode().IsRegular() || !os.SameFile(lstatBefore, fdStat) {
		return nil, fmt.Errorf("process_sample_replaced")
	}
	if fdStat.Size() > maxBytes {
		return nil, fmt.Errorf("process_sample_exceeds_limit")
	}

	var buf bytes.Buffer
	buf.Grow(int(fdStat.Size()))
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("process_sample_read_failed")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if written > maxBytes {
		return nil, fmt.Errorf("process_sample_exceeds_limit")
	}
	lstatAfter, err := os.Lstat(binPath)
	if err != nil || !os.SameFile(fdStat, lstatAfter) || lstatAfter.Size() != written {
		return nil, fmt.Errorf("process_sample_replaced")
	}
	if hex.EncodeToString(h.Sum(nil)) != expectedSHA256 {
		return nil, fmt.Errorf("process_sample_digest_mismatch")
	}
	return buf.Bytes(), nil
}
