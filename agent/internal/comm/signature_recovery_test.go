package comm

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/alinksec/alinksec-agent/internal/virusscan"
)

// Simulate a crash after the directory switch but before the terminal ACK
// reaches the command journal. The version alone cannot recover that ACK.
func TestSignatureRecoveryRequiresMatchingInstalledCommand(t *testing.T) {
	var pkg bytes.Buffer
	z := zip.NewWriter(&pkg)
	for name, data := range map[string]string{
		"manifest.json": `{"db_version":"v1","hash_count":1}`,
		"hashes.txt":    strings.Repeat("a", 64) + " Test.Entry 3\n",
	} {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"installed", "different-command", "changed-bytes"} {
		t.Run(scenario, func(t *testing.T) {
			work := t.TempDir()
			c := persistentTestClient(t, work)
			var downloads atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				downloads.Add(1)
				w.Write(pkg.Bytes())
			}))
			defer server.Close()
			if err := os.MkdirAll(filepath.Join(work, "certs"), 0700); err != nil {
				t.Fatal(err)
			}
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			if err := os.WriteFile(filepath.Join(work, "certs", "ca.crt"), ca, 0600); err != nil {
				t.Fatal(err)
			}
			update := &pb.CmdSignatureUpdate{DbVersion: "v1", DownloadUrl: server.URL + "/full", Sha256: fmt.Sprintf("%x", sha256.Sum256(pkg.Bytes()))}
			cmd := &pb.Command{CmdId: "pending", Payload: &pb.Command_SignatureUpdate{SignatureUpdate: update}}
			digest, err := commandDigest(cmd)
			if err != nil {
				t.Fatal(err)
			}
			if ack, err := c.dedup.CheckOrBegin(cmd.CmdId, classifyCommand(cmd), digest); err != nil || ack != nil {
				t.Fatal("could not persist command intent", err)
			}
			if scenario == "different-command" {
				other := cloneCmdWithIssuedAt(cmd, 0)
				other.CmdId = "different"
				digest, err = commandDigest(other)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := virusscan.UpdateLegacy(context.Background(), work, virusscan.UpdateSpec{Version: update.DbVersion, URL: update.DownloadUrl, SHA256: update.Sha256, CommandDigest: digest}); err != nil {
				t.Fatal(err)
			}
			if scenario == "changed-bytes" {
				if err := os.WriteFile(filepath.Join(virusscan.DBDir(work), "hashes.txt"), []byte(strings.Repeat("b", 64)+" Test.Entry 3\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			restarted := persistentTestClient(t, work)
			restarted.reconcileInterruptedCommands()
			report, err := restarted.queue.Peek()
			if err != nil || report.GetAck() == nil || report.GetAck().GetCmdId() != cmd.CmdId || !report.GetReliable() {
				t.Fatal("missing recovery ACK", err)
			}
			want := pb.RptAck_FAILED
			if scenario == "installed" {
				want = pb.RptAck_DONE
			}
			update.DownloadUrl += "?token=new"
			replay := restarted.handleCommand(cmd, nil, context.Background())
			if report.GetAck().GetStage() != want || len(replay) != 1 || replay[0].Stage != want || downloads.Load() != 1 {
				t.Fatal("incorrect recovered result or repeated download", report.GetAck(), replay)
			}
		})
	}
}
