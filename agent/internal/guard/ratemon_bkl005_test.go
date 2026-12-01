package guard

import (
	"crypto/sha256"
	"encoding/binary"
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
	"github.com/alinksec/alinksec-agent/internal/proto"
)

func deterministicCipherBytes(seed string, size int) []byte {
	out := make([]byte, 0, size)
	var block uint32
	for len(out) < size {
		h := sha256.New()
		h.Write([]byte(seed))
		var idx [4]byte
		binary.BigEndian.PutUint32(idx[:], block)
		h.Write(idx[:])
		sum := h.Sum(nil)
		need := size - len(out)
		if need > len(sum) {
			need = len(sum)
		}
		out = append(out, sum[:need]...)
		block++
	}
	return out
}

func deterministicPlainText(label string, size int) []byte {
	line := fmt.Sprintf("2026-12-01T12:00:00Z INFO worker=%s status=ok processed=42 msg=normal_batch_workload\n", label)
	var b strings.Builder
	for b.Len() < size {
		b.WriteString(line)
	}
	return []byte(b.String()[:size])
}

func writeTestFile(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func makeValidPEPrefix(totalSize int) []byte {
	if totalSize < 128 {
		totalSize = 128
	}
	buf := make([]byte, totalSize)
	buf[0] = 'M'
	buf[1] = 'Z'
	const peOffset = 0x80
	if totalSize < peOffset+4 {
		buf = make([]byte, peOffset+4)
		buf[0] = 'M'
		buf[1] = 'Z'
	}
	binary.LittleEndian.PutUint32(buf[60:64], peOffset)
	copy(buf[peOffset:peOffset+4], []byte{'P', 'E', 0x00, 0x00})
	cipher := deterministicCipherBytes("pe-section", len(buf)-(peOffset+4))
	copy(buf[peOffset+4:], cipher)
	return buf
}

func TestBKL005_RenameExtBurst_WithLargeEncryptionHeader(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-10 * time.Second)
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("doc_%02d.docx", i))
		writeTestFile(t, p, deterministicPlainText("doc", 1024), t0)
	}
	prev := snapshotTree(dir)

	t1 := t0.Add(2 * time.Second)
	for i := 0; i < 10; i++ {
		oldP := filepath.Join(dir, fmt.Sprintf("doc_%02d.docx", i))
		if err := os.Remove(oldP); err != nil {
			t.Fatal(err)
		}
		newP := filepath.Join(dir, fmt.Sprintf("doc_%02d.docx.locked", i))
		// Add 2 KiB header/footer overhead (> 16B legacy limit).
		writeTestFile(t, newP, deterministicCipherBytes(fmt.Sprintf("locked-%d", i), 3072), t1)
	}
	cur, truncated := snapshotTreeBounded(dir)
	if truncated {
		t.Fatal("unexpected truncation")
	}
	res := diffSnapshotWithOptions(prev, cur, truncated)
	if res.Renames != 10 || res.ExtChanges != 10 {
		t.Fatalf("expected 10 paired ext-change renames, got renames=%d extChanges=%d", res.Renames, res.ExtChanges)
	}
	var history []rateWindowSlot
	var stats RansomBehaviorStats
	dec := evaluateRateResult(res, &history, 6, 0.8, t0, t1, 10*time.Second, &stats)
	if !dec.Triggered || dec.Path != "rename_ext_burst" {
		t.Fatalf("expected rename_ext_burst trigger, got %+v", dec)
	}
	if stats.TriggersRenameExt != 1 {
		t.Fatalf("expected TriggersRenameExt=1, got %+v", stats)
	}
}

func TestBKL005_InplaceEntropyBurst_NoExtChange(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-10 * time.Second)
	exts := []string{".txt", ".docx", ".pdf"}
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("report_%02d%s", i, exts[i%len(exts)]))
		writeTestFile(t, p, deterministicPlainText(fmt.Sprintf("report-%d", i), 2048), t0)
	}
	prev := snapshotTree(dir)

	t1 := t0.Add(2 * time.Second)
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("report_%02d%s", i, exts[i%len(exts)]))
		// Overwrite in place keeping exact original extension (no magic header).
		writeTestFile(t, p, deterministicCipherBytes(fmt.Sprintf("inplace-%d", i), 2048), t1)
	}
	cur, truncated := snapshotTreeBounded(dir)
	res := diffSnapshotWithOptions(prev, cur, truncated)
	if res.ExtChanges != 0 || len(res.Modified) != 10 {
		t.Fatalf("expected 10 in-place modified files and 0 ext changes, got mod=%d ext=%d", len(res.Modified), res.ExtChanges)
	}
	var history []rateWindowSlot
	var stats RansomBehaviorStats
	dec := evaluateRateResult(res, &history, 6, 0.8, t0, t1, 10*time.Second, &stats)
	if !dec.Triggered || dec.Path != "inplace_entropy_burst" {
		t.Fatalf("expected inplace_entropy_burst, got %+v", dec)
	}
	if res.HighEntropyModified != 10 || stats.TriggersInplaceEntropy != 1 {
		t.Fatalf("unexpected stats/counts: highEntropy=%d stats=%+v", res.HighEntropyModified, stats)
	}
}

func TestBKL005_UnpairedReplaceBurst_RandomNamesAndHeaderOverhead(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-10 * time.Second)
	for i := 0; i < 10; i++ {
		p := filepath.Join(dir, fmt.Sprintf("finance_%02d.csv", i))
		writeTestFile(t, p, deterministicPlainText("csv", 2048), t0)
	}
	prev := snapshotTree(dir)

	t1 := t0.Add(2 * time.Second)
	for i := 0; i < 10; i++ {
		if err := os.Remove(filepath.Join(dir, fmt.Sprintf("finance_%02d.csv", i))); err != nil {
			t.Fatal(err)
		}
		// Random destination filename and 8 KiB size jump -> not paired by Tier 1 or Tier 2.
		newP := filepath.Join(dir, fmt.Sprintf("x9k_%02d_payload.bin", i))
		writeTestFile(t, newP, deterministicCipherBytes(fmt.Sprintf("unpaired-%d", i), 10240), t1)
	}
	cur, truncated := snapshotTreeBounded(dir)
	res := diffSnapshotWithOptions(prev, cur, truncated)
	if len(res.UnpairedVanished) != 10 || len(res.UnpairedCreated) != 10 {
		t.Fatalf("expected 10 unpaired vanished/created, got vanished=%d created=%d", len(res.UnpairedVanished), len(res.UnpairedCreated))
	}
	var history []rateWindowSlot
	var stats RansomBehaviorStats
	dec := evaluateRateResult(res, &history, 6, 0.8, t0, t1, 10*time.Second, &stats)
	if !dec.Triggered || dec.Path != "unpaired_replace_burst" {
		t.Fatalf("expected unpaired_replace_burst, got %+v", dec)
	}
	if stats.TriggersUnpairedReplace != 1 {
		t.Fatalf("expected TriggersUnpairedReplace=1, got %+v", stats)
	}
}

func TestBKL005_SlowMultiWindow_InplaceAndRename(t *testing.T) {
	dir := t.TempDir()
	base := time.Now().Add(-40 * time.Second)
	for i := 0; i < 20; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("slow_%02d.txt", i)), deterministicPlainText("slow", 2048), base)
	}
	prev := snapshotTree(dir)

	var history []rateWindowSlot
	var stats RansomBehaviorStats
	const threshold = 8 // single-window requires > 8; slowThreshold = max(8+4, 8+2) = 12

	// 4 windows x 4 encrypted files = 16 > 12 (never exceeds single-window threshold 8).
	var triggered behaviorDecision
	for w := 0; w < 4; w++ {
		wt := base.Add(time.Duration(w+1) * 5 * time.Second)
		for j := 0; j < 4; j++ {
			idx := w*4 + j
			p := filepath.Join(dir, fmt.Sprintf("slow_%02d.txt", idx))
			if j%2 == 0 {
				writeTestFile(t, p, deterministicCipherBytes(fmt.Sprintf("slow-in-%d", idx), 2048), wt)
			} else {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				writeTestFile(t, p+".locked", deterministicCipherBytes(fmt.Sprintf("slow-ren-%d", idx), 4096), wt)
			}
		}
		cur, truncated := snapshotTreeBounded(dir)
		res := diffSnapshotWithOptions(prev, cur, truncated)
		prev = cur
		dec := evaluateRateResult(res, &history, threshold, 0.8, wt.Add(-5*time.Second), wt, 10*time.Second, &stats)
		if w < 3 && dec.Triggered {
			t.Fatalf("window %d triggered early: %+v", w, dec)
		}
		if w == 3 {
			triggered = dec
		}
	}
	if !triggered.Triggered || triggered.Path != "slow_multi_window" {
		t.Fatalf("expected slow_multi_window on 4th window, got %+v", triggered)
	}
	if triggered.WindowCount != 4 || triggered.SuspiciousCount != 16 {
		t.Fatalf("unexpected slow_multi_window counts: %+v", triggered)
	}
	if stats.TriggersSlowMultiWindow != 1 {
		t.Fatalf("expected TriggersSlowMultiWindow=1, got %+v", stats)
	}
}

func TestBKL005_StagingTempToCiphertext_StillDetected(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-10 * time.Second)
	for i := 0; i < 10; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("stage_%02d.tmp", i)), deterministicPlainText("stage", 2048), t0)
	}
	prev := snapshotTree(dir)

	t1 := t0.Add(2 * time.Second)
	for i := 0; i < 10; i++ {
		oldP := filepath.Join(dir, fmt.Sprintf("stage_%02d.tmp", i))
		if err := os.Remove(oldP); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("stage_%02d.locked", i)), deterministicCipherBytes(fmt.Sprintf("stage-c-%d", i), 2048), t1)
	}
	cur, truncated := snapshotTreeBounded(dir)
	res := diffSnapshotWithOptions(prev, cur, truncated)
	if res.StagingRenames != 10 {
		t.Fatalf("expected StagingRenames=10, got %d", res.StagingRenames)
	}
	var history []rateWindowSlot
	var stats RansomBehaviorStats
	dec := evaluateRateResult(res, &history, 6, 0.8, t0, t1, 10*time.Second, &stats)
	if !dec.Triggered || dec.Path != "rename_ext_burst" {
		t.Fatalf("expected opaque staging->locked rename to trigger rename_ext_burst, got %+v", dec)
	}
}

func TestBKL005_NormalBatchWorkloads_NoFalsePositives(t *testing.T) {
	const threshold = 6
	const ratio = 0.8

	tests := []struct {
		name string
		run  func(t *testing.T, dir string)
	}{
		{
			name: "plain_text_batch_inplace",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				exts := []string{".log", ".json", ".csv", ".sql"}
				for i := 0; i < 14; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("app_%02d%s", i, exts[i%len(exts)])), deterministicPlainText("v1", 2048), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 14; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("app_%02d%s", i, exts[i%len(exts)])), deterministicPlainText("v2", 2560), t1)
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("plain text batch triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "benign_compressed_media_binary_formats",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				specs := []struct {
					ext    string
					prefix []byte
				}{
					{".gz", []byte{0x1f, 0x8b, 0x08, 0x00}},
					{".zip", []byte{'P', 'K', 0x03, 0x04}},
					{".png", []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}},
					{".pdf", []byte("%PDF-1.7\n")},
					{".sqlite", []byte("SQLite format 3\x00")},
					{".elf", []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01}},
				}
				for i := 0; i < 14; i++ {
					ext := ".exe"
					if i < 12 {
						ext = specs[i%len(specs)].ext
					}
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("asset_%02d%s", i, ext)), deterministicPlainText("old", 512), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 14; i++ {
					if i < 12 {
						sp := specs[i%len(specs)]
						payload := append(append([]byte(nil), sp.prefix...), deterministicCipherBytes(fmt.Sprintf("fmt2-%d", i), 4096)...)
						writeTestFile(t, filepath.Join(dir, fmt.Sprintf("asset_%02d%s", i, sp.ext)), payload, t1)
					} else {
						writeTestFile(t, filepath.Join(dir, fmt.Sprintf("asset_%02d.exe", i)), makeValidPEPrefix(4096), t1)
					}
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				var stats RansomBehaviorStats
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, &stats)
				if dec.Triggered {
					t.Fatalf("benign format batch triggered falsely: %+v", dec)
				}
				if stats.BenignFormatSkipped < 14 {
					t.Fatalf("expected all 14 benign headers skipped, got %d", stats.BenignFormatSkipped)
				}
			},
		},
		{
			name: "batch_rename_same_extension",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				for i := 0; i < 12; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("raw_%02d.txt", i)), deterministicPlainText("same", 1024), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 12; i++ {
					_ = os.Remove(filepath.Join(dir, fmt.Sprintf("raw_%02d.txt", i)))
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("archive_%02d.txt", i)), deterministicPlainText("same", 1024), t1)
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("same-ext rename triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "atomic_staging_rename_to_benign_targets",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				for i := 0; i < 12; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("export_%02d.tmp", i)), deterministicPlainText("exp", 2048), t0)
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("bundle_%02d.part", i)), deterministicCipherBytes("gz", 2048), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 12; i++ {
					_ = os.Remove(filepath.Join(dir, fmt.Sprintf("export_%02d.tmp", i)))
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("export_%02d.csv", i)), deterministicPlainText("exp", 2048), t1)
					_ = os.Remove(filepath.Join(dir, fmt.Sprintf("bundle_%02d.part", i)))
					gz := append([]byte{0x1f, 0x8b, 0x08, 0x00}, deterministicCipherBytes(fmt.Sprintf("gz-%d", i), 2044)...)
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("bundle_%02d.gz", i)), gz, t1)
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("benign staging renames triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "batch_backup_create_only",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				writeTestFile(t, filepath.Join(dir, "keep.txt"), deterministicPlainText("keep", 512), t0)
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 12; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("backup_%02d.enc", i)), deterministicCipherBytes(fmt.Sprintf("bkp-%d", i), 4096), t1)
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("create-only backup triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "batch_cleanup_delete_only",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				for i := 0; i < 12; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("old_%02d.log", i)), deterministicPlainText("old", 1024), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 12; i++ {
					_ = os.Remove(filepath.Join(dir, fmt.Sprintf("old_%02d.log", i)))
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("delete-only cleanup triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "git_checkout_build_replace",
			run: func(t *testing.T, dir string) {
				t0 := time.Now().Add(-10 * time.Second)
				for i := 0; i < 12; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("old_mod_%02d.js", i)), deterministicPlainText("oldjs", 1024), t0)
				}
				prev := snapshotTree(dir)
				t1 := t0.Add(2 * time.Second)
				for i := 0; i < 12; i++ {
					_ = os.Remove(filepath.Join(dir, fmt.Sprintf("old_mod_%02d.js", i)))
					if i%2 == 0 {
						writeTestFile(t, filepath.Join(dir, fmt.Sprintf("dist_%02d.js", i)), deterministicPlainText("newjs", 5120), t1)
					} else {
						png := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, deterministicCipherBytes(fmt.Sprintf("png-%d", i), 4096)...)
						writeTestFile(t, filepath.Join(dir, fmt.Sprintf("icon_%02d.png", i)), png, t1)
					}
				}
				cur, trunc := snapshotTreeBounded(dir)
				res := diffSnapshotWithOptions(prev, cur, trunc)
				var history []rateWindowSlot
				dec := evaluateRateResult(res, &history, threshold, ratio, t0, t1, 10*time.Second, nil)
				if dec.Triggered {
					t.Fatalf("git checkout / build replace triggered falsely: %+v", dec)
				}
			},
		},
		{
			name: "sustained_normal_text_multi_window",
			run: func(t *testing.T, dir string) {
				base := time.Now().Add(-60 * time.Second)
				for i := 0; i < 8; i++ {
					writeTestFile(t, filepath.Join(dir, fmt.Sprintf("service_%02d.log", i)), deterministicPlainText("init", 1024), base)
				}
				prev := snapshotTree(dir)
				var history []rateWindowSlot
				for w := 0; w < 6; w++ {
					wt := base.Add(time.Duration(w+1) * 5 * time.Second)
					for j := 0; j < 4; j++ {
						writeTestFile(t, filepath.Join(dir, fmt.Sprintf("service_%02d.log", j)), deterministicPlainText(fmt.Sprintf("w%d", w), 1200+w*10), wt)
					}
					cur, trunc := snapshotTreeBounded(dir)
					res := diffSnapshotWithOptions(prev, cur, trunc)
					prev = cur
					dec := evaluateRateResult(res, &history, threshold, ratio, wt.Add(-5*time.Second), wt, 10*time.Second, nil)
					if dec.Triggered {
						t.Fatalf("sustained normal text edits triggered falsely on window %d: %+v", w, dec)
					}
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t, t.TempDir())
		})
	}
}

func TestBKL005_PEHeaderValidationCannotBeSpoofedByTwoBytes(t *testing.T) {
	spoofed := deterministicCipherBytes("mz-spoof", 1024)
	spoofed[0] = 'M'
	spoofed[1] = 'Z'
	// Ensure e_lfanew does not accidentally point to PE\0\0.
	binary.LittleEndian.PutUint32(spoofed[60:64], 0x80)
	spoofed[0x80] = 0xff
	if hasBenignFormatHeader(spoofed) {
		t.Fatal("spoofed MZ bytes must not be treated as valid PE")
	}
	if !hasBenignFormatHeader(makeValidPEPrefix(1024)) {
		t.Fatal("valid DOS+PE header should be recognized")
	}
}

func TestBKL005_SnapshotTruncation_NoFalseVanishBurst(t *testing.T) {
	prev := treeSnapshot{
		"/data/a.txt": {Size: 100, Mtime: 1, Ext: ".txt"},
		"/data/b.txt": {Size: 200, Mtime: 1, Ext: ".txt"},
		"/data/c.txt": {Size: 300, Mtime: 1, Ext: ".txt"},
	}
	partialCur := treeSnapshot{
		"/data/a.txt":      {Size: 100, Mtime: 1, Ext: ".txt"},
		"/data/new_01.bin": {Size: 100, Mtime: 2, Ext: ".bin"},
	}
	res := diffSnapshotWithOptions(prev, partialCur, true)
	if !res.SnapshotTruncated {
		t.Fatal("expected SnapshotTruncated=true")
	}
	if len(res.Vanished) != 0 || len(res.UnpairedVanished) != 0 || res.Renames != 0 {
		t.Fatalf("truncated snapshot must not emit vanished/rename events: %+v", res)
	}
	var history []rateWindowSlot
	var stats RansomBehaviorStats
	dec := evaluateRateResult(res, &history, 1, 0.5, time.Now().Add(-5*time.Second), time.Now(), 10*time.Second, &stats)
	if dec.Triggered || stats.SnapshotsTruncated != 1 {
		t.Fatalf("unexpected decision=%+v stats=%+v", dec, stats)
	}
}

func TestBKL005_GuardRateLoopEndToEndAndStats(t *testing.T) {
	dir := t.TempDir()
	work := t.TempDir()
	enabled := true
	cfg := &config.DecoyConfig{
		Enabled:       &enabled,
		Dirs:          []string{dir},
		WatchTrees:    []string{dir},
		CountPerDir:   1,
		RateWindowSec: 10,
		RateThreshold: 4,
		Response:      "alert_only",
	}
	cfg.Normalize()

	var events []*proto.RptSecurityEvent
	g := New(cfg, nil, work, slog.New(slog.NewTextHandler(io.Discard, nil)), func(ev *proto.RptSecurityEvent) {
		events = append(events, ev)
	})

	t0 := time.Now().Add(-10 * time.Second)
	for i := 0; i < 6; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("live_%02d.txt", i)), deterministicPlainText("live", 2048), t0)
	}
	g.rateLoop() // window 1: baseline
	if len(events) != 0 {
		t.Fatalf("baseline rateLoop should not emit events, got %d", len(events))
	}

	// Accumulate 2 suspicious files in window 2 (not enough to trigger), then verify UpdatePolicy clears history.
	t1 := t0.Add(2 * time.Second)
	for i := 0; i < 2; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("live_%02d.txt", i)), deterministicCipherBytes(fmt.Sprintf("pre-%d", i), 2048), t1)
	}
	g.rateLoop()
	if len(events) != 0 {
		t.Fatalf("2 modified files must not trigger threshold=4")
	}
	g.UpdatePolicy(cfg, nil)
	g.rateMu.Lock()
	histLen := len(g.rateHistory)
	g.rateMu.Unlock()
	if histLen != 0 {
		t.Fatalf("UpdatePolicy should reset rateHistory, got len=%d", histLen)
	}

	// Re-establish baseline, then overwrite 6 files in place with ciphertext -> inplace_entropy_burst.
	g.rateLoop()
	t2 := time.Now().Add(time.Second)
	for i := 0; i < 6; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("live_%02d.txt", i)), deterministicCipherBytes(fmt.Sprintf("burst-%d", i), 2048), t2)
	}
	g.rateLoop()
	if len(events) != 1 {
		t.Fatalf("expected 1 ransom_behavior event, got %d", len(events))
	}
	ev := events[0]
	if ev.RuleId != ruleRateID || ev.Type != "ransom_behavior" {
		t.Fatalf("unexpected event header: rule=%s type=%s", ev.RuleId, ev.Type)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(ev.Detail), &detail); err != nil {
		t.Fatal(err)
	}
	beh, ok := detail["behavior"].(map[string]any)
	if !ok || beh["path"] != "inplace_entropy_burst" {
		t.Fatalf("missing/unexpected behavior detail: %s", ev.Detail)
	}
	stats := g.RansomBehaviorStats()
	if stats.TriggersInplaceEntropy != 1 || stats.WindowsEvaluated < 2 {
		t.Fatalf("unexpected guard stats: %+v", stats)
	}
}
