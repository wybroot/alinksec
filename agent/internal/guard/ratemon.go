package guard

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

/* 加密速率与多路径勒索行为监测（docs/05 §2.1 触发② / BKL-005）：
 * 1. rename_ext_burst：目录树快照对比，支持追加扩展名/同词干改名（含大头加密开销）与随机命名大小配对；
 *    对临时暂存扩展名（如 .tmp -> .csv）与快照截断做误报隔离。
 * 2. inplace_entropy_burst：不改扩展名的批量原地高熵覆写（排除 ZIP/GZIP/PNG/PDF/SQLite/ELF/PE 等已知良性格式头）。
 * 3. unpaired_replace_burst：无尺寸配对的批量删旧建新且新文件呈高熵不透明密文。
 * 4. slow_multi_window：跨多个滑窗累积的低速率持续加密。 */

const (
	snapMaxDepth   = 5     // 目录树遍历深度上限（防误配打爆）
	snapMaxEntries = 20000 // 单树文件数上限

	entropySampleBytes     = 8192
	entropyMinFileBytes    = 256
	entropyThresholdSmall  = 6.9
	entropyThresholdStd    = 7.2
	maxBurstEntropySamples = 128
	maxBurstInspectTime    = 500 * time.Millisecond
	maxSlowEntropySamples  = 32
	maxSlowInspectTime     = 150 * time.Millisecond
	slowWindowMaxSlots     = 6
)

// fileEntry 快照条目：大小 + mtime + 扩展名
type fileEntry struct {
	Size  int64
	Mtime int64
	Ext   string
}

// treeSnapshot 一次目录树快照：path → entry
type treeSnapshot map[string]fileEntry

// rateResult 窗口对比结果
type rateResult struct {
	Modified                 []string // 写入（size/mtime 变化）
	Renames                  int      // 重命名对数
	ExtChanges               int      // 重命名中扩展名变化的数量
	Churn                    int      // 写入 + 重命名 总量
	Created                  []string
	Vanished                 []string
	RenameSources            []string
	RenameTargets            []string
	StagingRenames           int
	StagingTargets           []string
	UnpairedVanished         []string
	UnpairedCreated          []string
	HighEntropyModified      int
	HighEntropyModifiedPaths []string
	HighEntropyCreated       int
	HighEntropyCreatedPaths  []string
	EntropySampled           int
	BenignFormatSkipped      int
	SnapshotTruncated        bool
}

// RansomBehaviorStats exposes pure-numeric behavior detector telemetry for diagnostic bundles.
type RansomBehaviorStats struct {
	WindowsEvaluated        uint64 `json:"windows_evaluated"`
	SnapshotsTruncated      uint64 `json:"snapshots_truncated"`
	TriggersRenameExt       uint64 `json:"triggers_rename_ext"`
	TriggersInplaceEntropy  uint64 `json:"triggers_inplace_entropy"`
	TriggersUnpairedReplace uint64 `json:"triggers_unpaired_replace"`
	TriggersSlowMultiWindow uint64 `json:"triggers_slow_multi_window"`
	EntropyFilesSampled     uint64 `json:"entropy_files_sampled"`
	BenignFormatSkipped     uint64 `json:"benign_format_skipped"`
}

type behaviorDecision struct {
	Triggered        bool
	Path             string
	WindowCount      int
	SuspiciousCount  int
	SuspiciousRatio  float64
	Since            time.Time
	TriggerFiles     []string
	AttributionFiles []string
	Detail           map[string]any
}

type rateWindowSlot struct {
	since               time.Time
	at                  time.Time
	extChanges          int
	highEntropyModified int
	unpairedOpaquePairs int
	suspicious          int
	observed            int
	files               []string
	attribution         []string
}

// matches 触发判定：churn > threshold 且 extChanges/churn > ratio
func (r *rateResult) triggered(threshold int, ratio float64) bool {
	if r.Churn <= threshold || r.Churn == 0 {
		return false
	}
	return float64(r.ExtChanges)/float64(r.Churn) > ratio
}

func (r *rateResult) merge(other *rateResult) {
	if other == nil {
		return
	}
	r.Modified = append(r.Modified, other.Modified...)
	r.Created = append(r.Created, other.Created...)
	r.Vanished = append(r.Vanished, other.Vanished...)
	r.RenameSources = append(r.RenameSources, other.RenameSources...)
	r.RenameTargets = append(r.RenameTargets, other.RenameTargets...)
	r.StagingTargets = append(r.StagingTargets, other.StagingTargets...)
	r.UnpairedVanished = append(r.UnpairedVanished, other.UnpairedVanished...)
	r.UnpairedCreated = append(r.UnpairedCreated, other.UnpairedCreated...)
	r.Renames += other.Renames
	r.ExtChanges += other.ExtChanges
	r.StagingRenames += other.StagingRenames
	r.Churn += other.Churn
	if other.SnapshotTruncated {
		r.SnapshotTruncated = true
	}
}

// snapshotTree 遍历目录树生成快照（限深度/数量；符号链接不跟随）
func snapshotTree(root string) treeSnapshot {
	snap, _ := snapshotTreeBounded(root)
	return snap
}

func snapshotTreeBounded(root string) (treeSnapshot, bool) {
	remaining := snapMaxEntries
	return virusSnapshotBounded(root, &remaining, time.Now().Add(2*time.Second))
}

// diffSnapshot 对比前后快照：保持纯元数据接口兼容
func diffSnapshot(prev, cur treeSnapshot) *rateResult {
	return diffSnapshotWithOptions(prev, cur, false)
}

func diffSnapshotWithOptions(prev, cur treeSnapshot, curTruncated bool) *rateResult {
	r := &rateResult{SnapshotTruncated: curTruncated}
	created := map[string]fileEntry{}
	for p, e := range cur {
		if old, ok := prev[p]; ok {
			if e.Size != old.Size || e.Mtime != old.Mtime {
				r.Modified = append(r.Modified, p)
			}
		} else {
			created[p] = e
		}
	}
	sort.Strings(r.Modified)

	createdPaths := make([]string, 0, len(created))
	for c := range created {
		createdPaths = append(createdPaths, c)
	}
	sort.Strings(createdPaths)
	r.Created = append(r.Created, createdPaths...)

	if curTruncated {
		r.UnpairedCreated = append(r.UnpairedCreated, createdPaths...)
		r.Churn = len(r.Modified)
		return r
	}

	vanishedPaths := make([]string, 0)
	for p := range prev {
		if _, ok := cur[p]; !ok {
			vanishedPaths = append(vanishedPaths, p)
		}
	}
	sort.Strings(vanishedPaths)
	r.Vanished = append(r.Vanished, vanishedPaths...)

	used := make(map[string]bool, len(createdPaths))
	for _, p := range vanishedPaths {
		old := prev[p]
		match := pairVanishedFile(p, old, createdPaths, created, used)
		if match == "" {
			r.UnpairedVanished = append(r.UnpairedVanished, p)
			continue
		}
		used[match] = true
		r.RenameSources = append(r.RenameSources, p)
		r.RenameTargets = append(r.RenameTargets, match)
		r.Renames++
		targetExt := created[match].Ext
		if targetExt != old.Ext {
			if isStagingExt(old.Ext) && !isStagingExt(targetExt) {
				r.StagingRenames++
				r.StagingTargets = append(r.StagingTargets, match)
			} else {
				r.ExtChanges++
			}
		}
	}
	for _, c := range createdPaths {
		if !used[c] {
			r.UnpairedCreated = append(r.UnpairedCreated, c)
		}
	}
	// churn = 写入 + 重命名（未配对新增另行在 unpaired_replace_burst 评估）
	r.Churn = len(r.Modified) + r.Renames
	return r
}

func pairVanishedFile(vanishedPath string, old fileEntry, createdPaths []string, created map[string]fileEntry, used map[string]bool) string {
	dirP := path.Dir(vanishedPath)
	baseP := path.Base(vanishedPath)
	stemP := strings.TrimSuffix(baseP, path.Ext(baseP))

	// Tier 1: same-directory appended-extension (doc.docx -> doc.docx.locked) or same-stem rename (doc.docx -> doc.locked)
	// with size check accommodating header/footer encryption overhead.
	bestAppend := ""
	bestAppendDelta := int64(math.MaxInt64)
	bestStem := ""
	bestStemDelta := int64(math.MaxInt64)
	for _, c := range createdPaths {
		if used[c] || path.Dir(c) != dirP {
			continue
		}
		e := created[c]
		if !sizesCompatibleForStemRename(old.Size, e.Size) {
			continue
		}
		baseC := path.Base(c)
		delta := absInt64(e.Size - old.Size)
		if strings.HasPrefix(baseC, baseP+".") {
			if delta < bestAppendDelta {
				bestAppend = c
				bestAppendDelta = delta
			}
			continue
		}
		stemC := strings.TrimSuffix(baseC, path.Ext(baseC))
		if stemP != "" && stemP == stemC && e.Ext != old.Ext && delta < bestStemDelta {
			bestStem = c
			bestStemDelta = delta
		}
	}
	if bestAppend != "" {
		return bestAppend
	}
	if bestStem != "" {
		return bestStem
	}

	// Tier 2: size-based pairing for randomized destination names (same dir preferred).
	var exactAny, nearSame, nearAny string
	for _, c := range createdPaths {
		if used[c] {
			continue
		}
		e := created[c]
		sameDir := path.Dir(c) == dirP
		if e.Size == old.Size {
			if sameDir {
				return c
			}
			if exactAny == "" {
				exactAny = c
			}
			continue
		}
		if absInt64(e.Size-old.Size) <= 16 {
			if sameDir && nearSame == "" {
				nearSame = c
			} else if !sameDir && nearAny == "" {
				nearAny = c
			}
		}
	}
	if exactAny != "" {
		return exactAny
	}
	if nearSame != "" {
		return nearSame
	}
	return nearAny
}

func sizesCompatibleForStemRename(oldSize, newSize int64) bool {
	if oldSize == newSize {
		return true
	}
	if oldSize == 0 {
		return newSize >= 0 && newSize <= 4096
	}
	if oldSize <= 65536 {
		return newSize > 0 && newSize <= 131072
	}
	slack := oldSize / 4
	if slack < 65536 {
		slack = 65536
	}
	return newSize >= oldSize/2 && newSize <= oldSize+slack
}

func isStagingExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".tmp", ".temp", ".part", ".partial", ".crdownload", ".download", ".swp", ".swo", ".new", ".pending", ".writing":
		return true
	default:
		return false
	}
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func shannonEntropy(buf []byte) float64 {
	n := len(buf)
	if n == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range buf {
		counts[b]++
	}
	total := float64(n)
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func hasBenignFormatHeader(buf []byte) bool {
	n := len(buf)
	if n < 3 {
		return false
	}
	// GZIP, JPEG
	if (buf[0] == 0x1f && buf[1] == 0x8b && buf[2] == 0x08) ||
		(buf[0] == 0xff && buf[1] == 0xd8 && buf[2] == 0xff) {
		return true
	}
	if n < 4 {
		return false
	}
	// ZIP / OOXML / JAR
	if buf[0] == 'P' && buf[1] == 'K' && ((buf[2] == 0x03 && buf[3] == 0x04) || (buf[2] == 0x05 && buf[3] == 0x06) || (buf[2] == 0x07 && buf[3] == 0x08)) {
		return true
	}
	// ZSTD, BZIP2, LZ4, OGG, FLAC, Matroska/WebM, Parquet, ELF, Mach-O / Java class
	if bytes.Equal(buf[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}) ||
		(buf[0] == 'B' && buf[1] == 'Z' && buf[2] == 'h' && buf[3] >= '1' && buf[3] <= '9') ||
		bytes.Equal(buf[:4], []byte{0x04, 0x22, 0x4d, 0x18}) ||
		bytes.Equal(buf[:4], []byte("OggS")) ||
		bytes.Equal(buf[:4], []byte("fLaC")) ||
		bytes.Equal(buf[:4], []byte{0x1a, 0x45, 0xdf, 0xa3}) ||
		bytes.Equal(buf[:4], []byte("PAR1")) ||
		bytes.Equal(buf[:4], []byte{0x7f, 'E', 'L', 'F'}) ||
		bytes.Equal(buf[:4], []byte{0xfe, 0xed, 0xfa, 0xce}) ||
		bytes.Equal(buf[:4], []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(buf[:4], []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(buf[:4], []byte{0xcf, 0xfa, 0xed, 0xfe}) ||
		bytes.Equal(buf[:4], []byte{0xca, 0xfe, 0xba, 0xbe}) {
		return true
	}
	// PDF
	if n >= 5 && bytes.Equal(buf[:5], []byte("%PDF-")) {
		return true
	}
	// XZ, 7z, GIF
	if n >= 6 && (bytes.Equal(buf[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) ||
		bytes.Equal(buf[:6], []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}) ||
		bytes.Equal(buf[:6], []byte("GIF87a")) ||
		bytes.Equal(buf[:6], []byte("GIF89a"))) {
		return true
	}
	// RAR, Git pack
	if n >= 7 && (bytes.Equal(buf[:7], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x00}) ||
		bytes.Equal(buf[:7], []byte{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01}) ||
		bytes.Equal(buf[:7], []byte{'P', 'A', 'C', 'K', 0x00, 0x00, 0x00})) {
		return true
	}
	// PNG, OLE2, MP4/MOV
	if n >= 8 && (bytes.Equal(buf[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) ||
		bytes.Equal(buf[:8], []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}) ||
		bytes.Equal(buf[4:8], []byte("ftyp"))) {
		return true
	}
	// RIFF WEBP / AVI / WAVE
	if n >= 12 && bytes.Equal(buf[:4], []byte("RIFF")) &&
		(bytes.Equal(buf[8:12], []byte("WEBP")) || bytes.Equal(buf[8:12], []byte("AVI ")) || bytes.Equal(buf[8:12], []byte("WAVE"))) {
		return true
	}
	// SQLite
	if n >= 16 && bytes.Equal(buf[:16], []byte("SQLite format 3\x00")) {
		return true
	}
	// PE executable (must verify PE signature at e_lfanew inside header buffer)
	if n >= 64 && buf[0] == 'M' && buf[1] == 'Z' {
		peOffset := binary.LittleEndian.Uint32(buf[60:64])
		if peOffset >= 64 && int(peOffset)+4 <= n && bytes.Equal(buf[peOffset:peOffset+4], []byte{'P', 'E', 0x00, 0x00}) {
			return true
		}
	}
	return false
}

func inspectFileOpaqueEntropy(slashPath string, buf []byte) (sampled bool, opaqueHighEntropy bool, benignFormat bool) {
	native := filepath.FromSlash(slashPath)
	st, err := os.Lstat(native)
	if err != nil || !st.Mode().IsRegular() || st.Size() < entropyMinFileBytes {
		return false, false, false
	}
	f, err := os.Open(native)
	if err != nil {
		return false, false, false
	}
	n, err := f.Read(buf)
	_ = f.Close()
	if err != nil && n == 0 {
		return false, false, false
	}
	if n < entropyMinFileBytes {
		return false, false, false
	}
	if hasBenignFormatHeader(buf[:n]) {
		return true, false, true
	}
	thr := entropyThresholdStd
	if n < 512 {
		thr = entropyThresholdSmall
	}
	return true, shannonEntropy(buf[:n]) >= thr, false
}

func inspectPathsEntropy(paths []string, maxSamples int, budget time.Duration) (sampled, opaque, benign int, opaquePaths []string) {
	if len(paths) == 0 || maxSamples <= 0 {
		return 0, 0, 0, nil
	}
	deadline := time.Now().Add(budget)
	var buf [entropySampleBytes]byte
	for _, p := range paths {
		if sampled >= maxSamples || (budget > 0 && time.Now().After(deadline)) {
			break
		}
		ok, high, isBenign := inspectFileOpaqueEntropy(p, buf[:])
		if !ok {
			continue
		}
		sampled++
		if isBenign {
			benign++
		} else if high {
			opaque++
			opaquePaths = append(opaquePaths, p)
		}
	}
	return sampled, opaque, benign, opaquePaths
}

func evaluateRateResult(
	r *rateResult,
	history *[]rateWindowSlot,
	threshold int,
	ratio float64,
	since, now time.Time,
	windowDur time.Duration,
	stats *RansomBehaviorStats,
) behaviorDecision {
	if r == nil {
		return behaviorDecision{}
	}
	if stats != nil {
		stats.WindowsEvaluated++
		if r.SnapshotTruncated {
			stats.SnapshotsTruncated++
		}
		defer func() {
			stats.EntropyFilesSampled += uint64(r.EntropySampled)
			stats.BenignFormatSkipped += uint64(r.BenignFormatSkipped)
		}()
	}

	effectiveRatio := ratio
	if effectiveRatio <= 0 {
		effectiveRatio = 0.8
	}
	entropyRatio := effectiveRatio
	if entropyRatio < 0.5 {
		entropyRatio = 0.5
	}
	if entropyRatio > 0.95 {
		entropyRatio = 0.95
	}

	// Path 1: rename_ext_burst (includes verifying staging renames only if targets are opaque ciphertext).
	if r.StagingRenames > threshold && r.ExtChanges == 0 && len(r.StagingTargets) > 0 {
		sampled, opaque, benign, _ := inspectPathsEntropy(r.StagingTargets, maxBurstEntropySamples, maxBurstInspectTime)
		r.EntropySampled += sampled
		r.BenignFormatSkipped += benign
		if sampled > 0 && float64(opaque)/float64(sampled) >= entropyRatio &&
			(opaque > threshold || (threshold >= maxBurstEntropySamples && sampled == maxBurstEntropySamples)) {
			r.ExtChanges += r.StagingRenames
		}
	}
	if r.triggered(threshold, ratio) {
		if stats != nil {
			stats.TriggersRenameExt++
		}
		trig := make([]string, 0, len(r.Modified)+len(r.Created)+len(r.Vanished))
		trig = append(trig, r.Modified...)
		trig = append(trig, r.Created...)
		trig = append(trig, r.Vanished...)
		attrib := make([]string, 0, len(r.Modified)+len(r.Vanished))
		attrib = append(attrib, r.Modified...)
		attrib = append(attrib, r.Vanished...)
		extRatio := float64(r.ExtChanges) / float64(r.Churn)
		return behaviorDecision{
			Triggered:        true,
			Path:             "rename_ext_burst",
			WindowCount:      1,
			SuspiciousCount:  r.ExtChanges,
			SuspiciousRatio:  extRatio,
			Since:            since,
			TriggerFiles:     dedupeLimitedPaths(trig, 200),
			AttributionFiles: dedupeLimitedPaths(attrib, 200),
			Detail: map[string]any{
				"path":             "rename_ext_burst",
				"window_count":     1,
				"suspicious_count": r.ExtChanges,
				"churn":            r.Churn,
				"renames":          r.Renames,
				"ext_changes":      r.ExtChanges,
				"staging_renames":  r.StagingRenames,
				"ratio":            extRatio,
				"truncated":        r.SnapshotTruncated,
			},
		}
	}

	// Path 2: inplace_entropy_burst
	modifiedInspected := false
	if len(r.Modified) > threshold {
		modifiedInspected = true
		sampled, opaque, benign, opaquePaths := inspectPathsEntropy(r.Modified, maxBurstEntropySamples, maxBurstInspectTime)
		r.EntropySampled += sampled
		r.BenignFormatSkipped += benign
		r.HighEntropyModified = opaque
		r.HighEntropyModifiedPaths = opaquePaths
		if sampled > 0 && float64(opaque)/float64(sampled) >= entropyRatio &&
			(opaque > threshold || (threshold >= maxBurstEntropySamples && sampled == maxBurstEntropySamples)) {
			if stats != nil {
				stats.TriggersInplaceEntropy++
			}
			entRatio := float64(opaque) / float64(sampled)
			return behaviorDecision{
				Triggered:        true,
				Path:             "inplace_entropy_burst",
				WindowCount:      1,
				SuspiciousCount:  opaque,
				SuspiciousRatio:  entRatio,
				Since:            since,
				TriggerFiles:     dedupeLimitedPaths(opaquePaths, 200),
				AttributionFiles: dedupeLimitedPaths(opaquePaths, 200),
				Detail: map[string]any{
					"path":                  "inplace_entropy_burst",
					"window_count":          1,
					"suspicious_count":      opaque,
					"modified_count":        len(r.Modified),
					"entropy_sampled":       r.EntropySampled,
					"benign_format_skipped": r.BenignFormatSkipped,
					"ratio":                 entRatio,
					"truncated":             r.SnapshotTruncated,
				},
			}
		}
	}

	// Path 3: unpaired_replace_burst
	unpairedInspected := false
	if len(r.UnpairedVanished) > threshold && len(r.UnpairedCreated) > threshold {
		unpairedInspected = true
		sampled, opaque, benign, opaquePaths := inspectPathsEntropy(r.UnpairedCreated, maxBurstEntropySamples, maxBurstInspectTime)
		r.EntropySampled += sampled
		r.BenignFormatSkipped += benign
		r.HighEntropyCreated = opaque
		r.HighEntropyCreatedPaths = opaquePaths
		pairedCount := minInt(len(r.UnpairedVanished), opaque)
		if sampled > 0 && float64(opaque)/float64(sampled) >= entropyRatio &&
			(pairedCount > threshold || (threshold >= maxBurstEntropySamples && sampled == maxBurstEntropySamples)) {
			if stats != nil {
				stats.TriggersUnpairedReplace++
			}
			entRatio := float64(opaque) / float64(sampled)
			trig := make([]string, 0, len(r.UnpairedCreated)+len(r.UnpairedVanished))
			trig = append(trig, r.UnpairedCreated...)
			trig = append(trig, r.UnpairedVanished...)
			attrib := make([]string, 0, len(r.UnpairedVanished)+len(opaquePaths))
			attrib = append(attrib, r.UnpairedVanished...)
			attrib = append(attrib, opaquePaths...)
			return behaviorDecision{
				Triggered:        true,
				Path:             "unpaired_replace_burst",
				WindowCount:      1,
				SuspiciousCount:  pairedCount,
				SuspiciousRatio:  entRatio,
				Since:            since,
				TriggerFiles:     dedupeLimitedPaths(trig, 200),
				AttributionFiles: dedupeLimitedPaths(attrib, 200),
				Detail: map[string]any{
					"path":                  "unpaired_replace_burst",
					"window_count":          1,
					"suspicious_count":      pairedCount,
					"unpaired_vanished":     len(r.UnpairedVanished),
					"unpaired_created":      len(r.UnpairedCreated),
					"high_entropy_created":  opaque,
					"entropy_sampled":       r.EntropySampled,
					"benign_format_skipped": r.BenignFormatSkipped,
					"ratio":                 entRatio,
					"truncated":             r.SnapshotTruncated,
				},
			}
		}
	}

	// Path 4: slow_multi_window
	if history == nil {
		return behaviorDecision{}
	}
	if windowDur <= 0 {
		windowDur = 10 * time.Second
	}
	maxAge := 6*windowDur + 5*time.Second
	if maxAge < 65*time.Second {
		maxAge = 65 * time.Second
	}
	kept := (*history)[:0]
	for _, slot := range *history {
		if now.Sub(slot.at) <= maxAge {
			kept = append(kept, slot)
		}
	}
	*history = kept

	if !modifiedInspected && len(r.Modified) >= 1 {
		sampled, opaque, benign, opaquePaths := inspectPathsEntropy(r.Modified, maxSlowEntropySamples, maxSlowInspectTime)
		r.EntropySampled += sampled
		r.BenignFormatSkipped += benign
		r.HighEntropyModified = opaque
		r.HighEntropyModifiedPaths = opaquePaths
	}
	if !unpairedInspected && minInt(len(r.UnpairedVanished), len(r.UnpairedCreated)) >= 1 {
		sampled, opaque, benign, opaquePaths := inspectPathsEntropy(r.UnpairedCreated, maxSlowEntropySamples, maxSlowInspectTime)
		r.EntropySampled += sampled
		r.BenignFormatSkipped += benign
		r.HighEntropyCreated = opaque
		r.HighEntropyCreatedPaths = opaquePaths
	}

	unpairedOpaque := minInt(len(r.UnpairedVanished), r.HighEntropyCreated)
	suspicious := r.ExtChanges + r.HighEntropyModified + unpairedOpaque
	observed := r.Churn + minInt(len(r.UnpairedVanished), len(r.UnpairedCreated))
	if observed < suspicious {
		observed = suspicious
	}

	if suspicious > 0 {
		var slotFiles, slotAttrib []string
		if r.ExtChanges > 0 {
			slotFiles = append(slotFiles, r.RenameTargets...)
			slotFiles = append(slotFiles, r.RenameSources...)
			slotAttrib = append(slotAttrib, r.RenameSources...)
		}
		if r.HighEntropyModified > 0 {
			slotFiles = append(slotFiles, r.HighEntropyModifiedPaths...)
			slotAttrib = append(slotAttrib, r.HighEntropyModifiedPaths...)
		}
		if unpairedOpaque > 0 {
			slotFiles = append(slotFiles, r.HighEntropyCreatedPaths...)
			slotFiles = append(slotFiles, r.UnpairedVanished...)
			slotAttrib = append(slotAttrib, r.UnpairedVanished...)
			slotAttrib = append(slotAttrib, r.HighEntropyCreatedPaths...)
		}
		*history = append(*history, rateWindowSlot{
			since:               since,
			at:                  now,
			extChanges:          r.ExtChanges,
			highEntropyModified: r.HighEntropyModified,
			unpairedOpaquePairs: unpairedOpaque,
			suspicious:          suspicious,
			observed:            observed,
			files:               dedupeLimitedPaths(slotFiles, 100),
			attribution:         dedupeLimitedPaths(slotAttrib, 100),
		})
		if len(*history) > slowWindowMaxSlots {
			*history = (*history)[len(*history)-slowWindowMaxSlots:]
		}
	}

	if len(*history) < 3 {
		return behaviorDecision{}
	}
	var cumSuspicious, cumObserved, cumExt, cumInplace, cumUnpaired int
	earliestSince := now
	for _, slot := range *history {
		cumSuspicious += slot.suspicious
		cumObserved += slot.observed
		cumExt += slot.extChanges
		cumInplace += slot.highEntropyModified
		cumUnpaired += slot.unpairedOpaquePairs
		if !slot.since.IsZero() && slot.since.Before(earliestSince) {
			earliestSince = slot.since
		}
	}
	slowThreshold := maxInt(threshold+threshold/2, threshold+2)
	if cumSuspicious <= slowThreshold || cumObserved == 0 {
		return behaviorDecision{}
	}
	cumRatio := float64(cumSuspicious) / float64(cumObserved)
	if cumRatio < entropyRatio {
		return behaviorDecision{}
	}

	if stats != nil {
		stats.TriggersSlowMultiWindow++
	}
	var allFiles, allAttrib []string
	for _, slot := range *history {
		allFiles = append(allFiles, slot.files...)
		allAttrib = append(allAttrib, slot.attribution...)
	}
	return behaviorDecision{
		Triggered:        true,
		Path:             "slow_multi_window",
		WindowCount:      len(*history),
		SuspiciousCount:  cumSuspicious,
		SuspiciousRatio:  cumRatio,
		Since:            earliestSince,
		TriggerFiles:     dedupeLimitedPaths(allFiles, 200),
		AttributionFiles: dedupeLimitedPaths(allAttrib, 200),
		Detail: map[string]any{
			"path":                  "slow_multi_window",
			"window_count":          len(*history),
			"suspicious_count":      cumSuspicious,
			"observed_count":        cumObserved,
			"ext_changes":           cumExt,
			"high_entropy_modified": cumInplace,
			"unpaired_opaque_pairs": cumUnpaired,
			"ratio":                 cumRatio,
			"truncated":             r.SnapshotTruncated,
		},
	}
}

func dedupeLimitedPaths(paths []string, limit int) []string {
	if len(paths) == 0 || limit <= 0 {
		return nil
	}
	seen := make(map[string]struct{}, minInt(len(paths), limit))
	out := make([]string, 0, minInt(len(paths), limit))
	for _, p := range paths {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
