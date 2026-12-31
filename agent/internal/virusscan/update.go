package virusscan

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/alinksec/alinksec-agent/internal/securehttp"
)

const downloadLimitRate = 2 << 20
const downloadTimeout = 10 * time.Minute
const maxPackageBytes int64 = 20 << 20

type UpdateSpec struct {
	Version, URL, SHA256              string
	DeltaURL, DeltaSHA256             string
	BaseVersion, BaseContent, Content string
	CommandDigest                     string // canonical command identity, never a URL or token
}

// Receipts contain no URLs or credentials. Only a verified final target is
// reported complete; a failed candidate leaves the previous library untouched.
type UpdateReceipt struct {
	Mode       string `json:"mode"`
	Version    string `json:"version"`
	Content    string `json:"content_sha256"`
	Downloaded int64  `json:"downloaded_bytes"`
	Fallback   string `json:"fallback,omitempty"`
}

func UpdateRelease(ctx context.Context, workDir string, spec UpdateSpec) (UpdateReceipt, error) {
	return updateRelease(ctx, workDir, spec, false)
}

// UpdateLegacy verifies the requested manifest version as well as the archive.
// Older commands do not carry an independent content digest or delta hints.
func UpdateLegacy(ctx context.Context, workDir string, spec UpdateSpec) (UpdateReceipt, error) {
	return updateRelease(ctx, workDir, UpdateSpec{Version: spec.Version, URL: spec.URL, SHA256: spec.SHA256, CommandDigest: spec.CommandDigest}, true)
}

func updateRelease(ctx context.Context, workDir string, spec UpdateSpec, legacy bool) (UpdateReceipt, error) {
	r := UpdateReceipt{Version: spec.Version, Content: spec.Content}
	_, urlErr := securehttp.ValidateURL(spec.URL)
	if urlErr != nil || !signatureVersion.MatchString(spec.Version) || !validDigest(spec.SHA256) || (!legacy && !validDigest(spec.Content)) || (spec.CommandDigest != "" && !validDigest(spec.CommandDigest)) {
		return r, fmt.Errorf("invalid release identity")
	}
	if spec.DeltaURL != "" && (!validDigest(spec.DeltaSHA256) || !validDigest(spec.BaseContent) || !signatureVersion.MatchString(spec.BaseVersion) || spec.BaseVersion == spec.Version) {
		return r, fmt.Errorf("invalid delta identity")
	}
	if spec.DeltaURL != "" {
		if _, err := securehttp.ValidateURL(spec.DeltaURL); err != nil {
			return r, fmt.Errorf("invalid delta URL")
		}
	}
	dctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	installMu.Lock()
	if err := recoverDB(workDir); err != nil {
		installMu.Unlock()
		return r, err
	}
	current := parseDB(DBDir(workDir))
	var digest string
	if current.Valid {
		if current.release != nil {
			digest = current.release.Receipt.Content
		} else if !legacy {
			digest, _ = contentDigest(DBDir(workDir))
		}
	}
	matches := digest == spec.Content
	if legacy {
		matches = current.release != nil && current.release.PackageSHA256 == spec.SHA256
	}
	if current.Valid && current.Version == spec.Version && matches {
		// Use the disk snapshot just verified, even if a previous scan cached
		// different bytes under the same version.
		dbMu.Lock()
		publishDB(DBDir(workDir), current)
		dbMu.Unlock()
		installMu.Unlock()
		r.Content = digest
		r.Mode = "already-current"
		return r, nil
	}
	installMu.Unlock()
	if spec.DeltaURL != "" {
		if !current.Valid || current.Version != spec.BaseVersion || digest != spec.BaseContent {
			r.Fallback = "base-mismatch"
		} else {
			pkg, n, downloadErr := downloadPackage(dctx, workDir, spec.DeltaURL)
			r.Downloaded += n
			if downloadErr == nil {
				r.Mode = "delta"
				downloadErr = installDB(workDir, pkg, spec.DeltaSHA256, &spec, &r)
			}
			if pkg != "" {
				os.Remove(pkg)
			}
			if downloadErr == nil {
				return r, nil
			}
			r.Fallback = "delta-failed"
		}
	}
	if dctx.Err() != nil {
		return r, dctx.Err()
	}
	pkg, n, err := downloadPackage(dctx, workDir, spec.URL)
	r.Downloaded += n
	if pkg != "" {
		defer os.Remove(pkg)
	}
	if err != nil {
		return r, err
	}
	r.Mode = "full"
	if legacy {
		r.Mode = "legacy"
	}
	if err = installDB(workDir, pkg, spec.SHA256, &spec, &r); err != nil {
		return r, err
	}
	return r, nil
}

func downloadPackage(ctx context.Context, workDir, url string) (string, int64, error) {
	resp, err := securehttp.Get(ctx, workDir, url, downloadTimeout)
	if err != nil {
		return "", 0, fmt.Errorf("signature download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength > maxPackageBytes {
		return "", 0, fmt.Errorf("signature download response rejected")
	}
	dir := filepath.Join(workDir, "virus")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", 0, err
	}
	out, err := os.CreateTemp(dir, "pkg-*.tmp")
	if err != nil {
		return "", 0, err
	}
	path := out.Name()
	n, err := copyLimited(ctx, out, io.LimitReader(resp.Body, maxPackageBytes+1))
	if n > maxPackageBytes {
		err = fmt.Errorf("signature download exceeds 20MiB")
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = out.Sync()
	}
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return "", n, err
	}
	return path, n, nil
}

func copyLimited(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 256<<10)
	var total int64
	start := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			written, err := dst.Write(buf[:n])
			total += int64(written)
			if err != nil {
				return total, err
			}
			if written != n {
				return total, io.ErrShortWrite
			}
			if delay := time.Duration(total)*time.Second/downloadLimitRate - time.Since(start); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return total, ctx.Err()
				case <-timer.C:
				}
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}
