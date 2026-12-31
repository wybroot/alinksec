package virusscan

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/alinksec/alinksec-agent/internal/securestate"
)

// The receipt moves with the verified directory. ZIP entries cannot provide
// this file. A delta never establishes the digest of a downloaded full ZIP.
type installedRelease struct {
	PackageSHA256 string        `json:"package_sha256,omitempty"`
	CommandDigest string        `json:"command_digest,omitempty"`
	Receipt       UpdateReceipt `json:"receipt"`
}

const releaseFile = ".release.json"

func writeInstalledRelease(dir string, release installedRelease) error {
	return securestate.WriteJSON(filepath.Join(dir, releaseFile), release)
}

func readInstalledRelease(dir, version string) (*installedRelease, error) {
	var record installedRelease
	if err := securestate.ReadJSON(filepath.Join(dir, releaseFile), &record); err != nil {
		if os.IsNotExist(err) {
			return nil, nil // Libraries installed before local receipts remain usable.
		}
		return nil, err
	}
	r := record.Receipt
	full := r.Mode == "full" || r.Mode == "legacy"
	if r.Version != version || (!full && r.Mode != "delta") ||
		(full && !validDigest(record.PackageSHA256)) || (!full && record.PackageSHA256 != "") ||
		(record.CommandDigest != "" && !validDigest(record.CommandDigest)) ||
		r.Downloaded < 0 || r.Downloaded > 2*maxPackageBytes+1 ||
		(r.Fallback != "" && r.Fallback != "base-mismatch" && r.Fallback != "delta-failed") {
		return nil, fmt.Errorf("invalid installed signature receipt")
	}
	content, err := contentDigest(dir)
	if err != nil || content != r.Content {
		return nil, fmt.Errorf("installed signature content mismatch")
	}
	return &record, nil
}

// InstalledReceipt checks disk rather than the in-memory scan snapshot. Only
// the exact command which switched this release may recover its final ACK.
func InstalledReceipt(workDir, commandDigest string) (UpdateReceipt, bool) {
	if !validDigest(commandDigest) {
		return UpdateReceipt{}, false
	}
	installMu.Lock()
	defer installMu.Unlock()
	if recoverDB(workDir) != nil {
		return UpdateReceipt{}, false
	}
	db := parseDB(DBDir(workDir))
	if !db.Valid || db.release == nil || db.release.CommandDigest != commandDigest {
		return UpdateReceipt{}, false
	}
	return db.release.Receipt, true
}
