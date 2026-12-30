//go:build linux

package baseline

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCentOS7CandidatesOnPrivateFiles(t *testing.T) {
	for pack, count := range map[string]int{"centos7-identity": 6, "centos7-log-metadata": 3} {
		raw, err := os.ReadFile("../../../deploy/baseline/packages/" + pack + "/linux-baseline.json")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Items []struct {
				Code  string
				Check json.RawMessage
			}
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Items) != count {
			t.Fatalf("invalid %s candidate: %v", pack, err)
		}
		for _, item := range doc.Items {
			t.Run(item.Code, func(t *testing.T) {
				cs, err := ParseCheck(string(item.Check))
				if err != nil {
					t.Fatal(err)
				}
				if os.Geteuid() != 0 && cs.Type != "local_accounts" {
					t.Skip("metadata fixtures require UID and GID 0")
				}
				var run func() ItemResult
				var path string
				if cs.Type == "linux_log_metadata" {
					root, group, _ := logFixture(t, cs.Target)
					path = filepath.Join(root, cs.Target)
					run = func() ItemResult { return logMetadataWithin(cs, root, group) }
				} else {
					paths := identityFixture(t)
					path = identityTarget(cs.Target, paths)
					if cs.Type == "local_identity_file" && strings.HasSuffix(path, "shadow") {
						if err := os.Chmod(path, 0); err != nil {
							t.Fatal(err)
						}
					}
					run = func() ItemResult { return localIdentityWithin(cs, paths) }
				}
				expect := func(pass, executionError bool) {
					t.Helper()
					got := run()
					requireIdentityRedacted(t, got)
					if strings.Contains(got.Actual+got.Message, "DO_NOT_REPORT_LOG_CONTENT") {
						t.Fatal("log contents escaped into evidence")
					}
					if got.Passed != pass || got.Error != executionError {
						t.Fatalf("pass=%t error=%t, got %+v", pass, executionError, got)
					}
				}
				expect(true, false)
				switch cs.Option {
				case "empty_password":
					writeIdentity(t, path, "root::1:0:99999:7:::\nservice:*:1:0:99999:7:::\nuser:!:1:0:99999:7:::\n", 0600)
				case "uid0_accounts":
					writeIdentity(t, path, "root:x:0:0::/:/bin/bash\nalias:x:0:0::/:/bin/bash\n", 0644)
				default:
					if err := os.Chmod(path, 0777); err != nil {
						t.Fatal(err)
					}
				}
				expect(false, false)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				expect(false, true)
			})
		}
	}
}
