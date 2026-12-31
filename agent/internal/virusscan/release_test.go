package virusscan

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
)

func TestLegacySameVersionRequiresVerifiedPackageAndInstalledBytes(t *testing.T) {
	work := t.TempDir()
	hash := strings.Repeat("a", 64)
	entries := map[string]string{"manifest.json": `{"db_version":"v1","hash_count":1}`, "hashes.txt": hash + " Original 3\n"}
	first := signatureZip(t, entries)
	installFixture(t, work, first) // Existing installations have no ZIP receipt.
	entries["hashes.txt"] = hash + " Revised 4\n"
	second := signatureZip(t, entries)
	var calls atomic.Int32
	server := signatureServer(t, work, func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.URL.Path == "/second" {
			w.Write(second)
			return
		}
		w.Write(first)
	})
	spec := UpdateSpec{Version: "v1", URL: server.URL + "/first?token=private", SHA256: digestBytes(first), CommandDigest: digestBytes([]byte("command-1"))}
	update := func(mode string, callsWant int32) {
		t.Helper()
		r, err := UpdateLegacy(context.Background(), work, spec)
		if err != nil || r.Mode != mode || calls.Load() != callsWant {
			t.Fatalf("update = %+v, downloads = %d, error = %v", r, calls.Load(), err)
		}
	}
	update("legacy", 1)
	update("already-current", 1)
	raw, err := os.ReadFile(filepath.Join(DBDir(work), releaseFile))
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), server.URL) {
		t.Fatal("missing receipt or stored download credentials", err)
	}
	if r, ok := InstalledReceipt(work, spec.CommandDigest); !ok || r.Mode != "legacy" || r.Content == "" {
		t.Fatal("verified command receipt not recoverable")
	}
	if _, ok := InstalledReceipt(work, digestBytes([]byte("different-command"))); ok {
		t.Fatal("receipt applied to another command")
	}
	// Keep the cached snapshot intact and edit a syntactically valid disk entry.
	if err := os.WriteFile(filepath.Join(DBDir(work), "hashes.txt"), []byte(hash+" Changed 5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := InstalledReceipt(work, spec.CommandDigest); ok {
		t.Fatal("modified files still proved completion")
	}
	update("legacy", 2)
	if entry, ok := ReloadDB(work).Lookup(hash); !ok || entry.Name != "Original" {
		t.Fatal("same-version disk change was not repaired")
	}
	spec.URL, spec.SHA256, spec.CommandDigest = server.URL+"/second", digestBytes(second), digestBytes([]byte("command-2"))
	update("legacy", 3)
	if entry, ok := LoadDB(work).Lookup(hash); !ok || entry.Name != "Revised" {
		t.Fatal("new package under the same version did not replace the cached snapshot")
	}
	update("already-current", 3)
}

func TestLegacyVersionMismatchPreservesInstalledLibraryAndScan(t *testing.T) {
	work := t.TempDir()
	marker := []byte("harmless retained signature fixture")
	entries := map[string]string{"manifest.json": `{"db_version":"base","hash_count":1}`, "hashes.txt": digestBytes(marker) + " Retained.Fixture 3\n"}
	base := signatureZip(t, entries)
	candidate := signatureZip(t, map[string]string{"manifest.json": `{"db_version":"other","hash_count":0}`, "hashes.txt": ""})
	injected := signatureZip(t, map[string]string{"manifest.json": `{"db_version":"target"}`, "hashes.txt": "", releaseFile: "{}"})
	server := signatureServer(t, work, func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/base":
			w.Write(base)
		case "/injected":
			w.Write(injected)
		default:
			w.Write(candidate)
		}
	})
	spec := UpdateSpec{Version: "base", SHA256: digestBytes(base), URL: server.URL + "/base"}
	if _, err := UpdateLegacy(context.Background(), work, spec); err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(work, slog.New(slog.NewTextHandler(io.Discard, nil)))
	original := LoadDB(work)
	spec.Version, spec.SHA256, spec.URL = "target", digestBytes(candidate), server.URL+"/other"
	if _, err := UpdateLegacy(context.Background(), work, spec); err == nil || !strings.Contains(err.Error(), "manifest version mismatch") {
		t.Fatal("wrong manifest with correct ZIP digest", err)
	}
	spec.SHA256, spec.URL = digestBytes(injected), server.URL+"/injected"
	if _, err := UpdateLegacy(context.Background(), work, spec); err == nil {
		t.Fatal("ZIP supplied an installation receipt")
	}
	if LoadDB(work) != original {
		t.Fatal("rejected candidate displaced active cache")
	}
	db := ReloadDB(work)
	if !db.Valid || db.Version != "base" || db.release == nil || db.release.PackageSHA256 != digestBytes(base) || db.release.Receipt.Content != fixtureIdentity(entries) {
		t.Fatal("rejected candidate changed the installed release")
	}
	path := filepath.Join(t.TempDir(), "marker.txt")
	if err := os.WriteFile(path, marker, 0600); err != nil {
		t.Fatal(err)
	}
	result := engine.Scan("retained", pb.CmdVirusScan_CUSTOM, []string{path}, work)
	if result.Status != pb.RptVirusResult_COMPLETE || result.DbVersion != "base" || len(result.Findings) != 1 || result.Findings[0].Name != "Retained.Fixture" {
		t.Fatal("scan did not use the previous library", result)
	}
}
