package comm

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/guard"
)

func TestDiagnosticZIPIncludesProcessMonitorStats(t *testing.T) {
	workDir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	enabled := false
	cfg := &config.Config{
		ServerAddr: "127.0.0.1:0",
		Decoy:      config.DecoyConfig{Enabled: &enabled},
	}
	cfg.Decoy.Normalize()
	grd := guard.New(&cfg.Decoy, nil, workDir, logger, nil)
	client, err := NewProtected(cfg, workDir, logger, nil)
	if err != nil {
		t.Fatalf("NewProtected failed: %v", err)
	}
	client.grd = grd

	zipBytes, err := client.diagnosticZIP("req-bkl001")
	if err != nil {
		t.Fatalf("diagnosticZIP failed: %v", err)
	}
	if strings.Contains(string(zipBytes), workDir) {
		t.Fatal("diagnostic bundle leaked host workDir")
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
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		pm, ok := payload["processMonitor"].(map[string]any)
		if !ok {
			t.Fatalf("missing processMonitor summary in runtime.json: %s", string(raw))
		}
		for _, field := range []string{
			"backend", "state", "reason",
			"events_received", "events_dropped", "queue_dropped",
			"poll_scans", "poll_catches", "event_catches",
			"exited_before_inspect", "last_latency_ms", "max_latency_ms",
		} {
			if _, exists := pm[field]; !exists {
				t.Fatalf("missing field %q in processMonitor: %+v", field, pm)
			}
		}
		return
	}
	t.Fatal("runtime.json not found in diagnostic zip")
}
