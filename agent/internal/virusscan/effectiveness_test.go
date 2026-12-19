package virusscan

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

// TestBuiltinScannerEffectivenessAndBoundaryMatrix (BKL-014 / BKL-015 / BKL-050):
// Benchmarks builtin hash + rule detection against controlled malicious markers,
// benign business files (0 false positives), and explicit uncovered boundaries
// (unexpanded archive, >2MiB rule prefix truncation).
func TestBuiltinScannerEffectivenessAndBoundaryMatrix(t *testing.T) {
	work := t.TempDir()
	corpusDir := t.TempDir()

	hashHitPath := filepath.Join(corpusDir, "sample-hash-hit.bin")
	hashHitPayload := []byte("HARMLESS_HASH_MATCH_FIXTURE_BKL014")
	if err := os.WriteFile(hashHitPath, hashHitPayload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(hashHitPayload)
	hashHex := hex.EncodeToString(sum[:])

	testDB(t, work, "bkl014-matrix", hashHex)
	if err := os.WriteFile(filepath.Join(DBDir(work), "manifest.json"), []byte(`{"db_version":"bkl014-matrix","hash_count":1,"rule_count":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	rulesJSON := `{"rules":[{"name":"Fixture.Script.Dropper","severity":4,"platform":"all","exts":[".sh",".py"],"max_mb":50,"condition":"all","strings":[{"type":"text","value":"HARMLESS_RULE_TRIGGER_TOKEN"}]}]}`
	if err := os.WriteFile(filepath.Join(DBDir(work), "rules.json"), []byte(rulesJSON), 0600); err != nil {
		t.Fatal(err)
	}
	ReloadDB(work)

	ruleHitPath := filepath.Join(corpusDir, "dropper.sh")
	if err := os.WriteFile(ruleHitPath, []byte("#!/bin/sh\n# HARMLESS_RULE_TRIGGER_TOKEN\necho ok\n"), 0600); err != nil {
		t.Fatal(err)
	}

	benignFiles := map[string]string{
		"deploy.sh":      "#!/bin/sh\necho deploying release\n",
		"service.py":     "def health():\n    return {'ok': True}\n",
		"README.txt":     "normal documentation file with no malicious token\n",
		"config.json":    `{"mode":"production","port":8443}`,
		"empty.sh":       "",
	}
	for name, content := range benignFiles {
		if err := os.WriteFile(filepath.Join(corpusDir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	archivePath := filepath.Join(corpusDir, "release.tar.gz")
	if err := os.WriteFile(archivePath, []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00}, 0600); err != nil {
		t.Fatal(err)
	}
	tailOnlyPath := filepath.Join(corpusDir, "large-script.py")
	tailBytes := make([]byte, ruleHeadBytes+128)
	for i := range tailBytes {
		tailBytes[i] = '#'
	}
	copy(tailBytes[ruleHeadBytes+16:], []byte("HARMLESS_RULE_TRIGGER_TOKEN"))
	if err := os.WriteFile(tailOnlyPath, tailBytes, 0600); err != nil {
		t.Fatal(err)
	}

	engine := NewEngine(work, quietLogger())
	res := engine.Scan("bkl014-effectiveness", pb.CmdVirusScan_CUSTOM, []string{corpusDir}, work)
	if res.GetStatus() != pb.RptVirusResult_COMPLETE {
		t.Fatalf("expected COMPLETE status, got %+v", res)
	}
	if res.GetFilesScanned() != 9 {
		t.Fatalf("expected 9 scanned files (2 hits + 5 benign + 2 uncovered-boundary), got %d", res.GetFilesScanned())
	}

	// Verify exact 2 detections (hash + rule) and 0 false positives on all 5 benign files.
	if len(res.GetFindings()) != 2 {
		t.Fatalf("expected exactly 2 findings (0 false positives), got %d: %+v", len(res.GetFindings()), res.GetFindings())
	}
	enginesSeen := map[string]bool{}
	for _, f := range res.GetFindings() {
		enginesSeen[f.GetEngine()] = true
		if f.GetActionTaken() != "quarantined" || f.GetQuarantineId() == "" {
			t.Fatalf("expected finding quarantined with id, got %+v", f)
		}
	}
	if !enginesSeen["hash"] || !enginesSeen["rule"] {
		t.Fatalf("expected both hash and rule engine hits, got %v", enginesSeen)
	}

	// Verify both uncovered boundaries (archive + >2MiB tail rule) are explicitly surfaced.
	issuesByCode := map[string]string{}
	for _, iss := range res.GetIssues() {
		issuesByCode[iss.GetCode()] = iss.GetPath()
	}
	if issuesByCode["archive_not_expanded"] != archivePath {
		t.Fatalf("expected archive_not_expanded for %s, got %+v", archivePath, res.GetIssues())
	}
	if issuesByCode["rule_prefix_truncated"] != tailOnlyPath {
		t.Fatalf("expected rule_prefix_truncated for %s, got %+v", tailOnlyPath, res.GetIssues())
	}
}
