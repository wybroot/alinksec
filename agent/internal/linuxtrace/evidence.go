// Package linuxtrace correlates Linux file writes/renames with live kernel
// process instances via fanotify (FAN_REPORT_DFID_NAME + FAN_REPORT_PIDFD).
// File activity alone never triggers a response; guard supplies changed paths.
package linuxtrace

import (
	"context"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	SourceName     = "linux_writer_evidence"
	maxRoots       = 64
	maxObjects     = 4096
	maxWrites      = 4096
	maxWatchedDirs = 2048
	retention      = 120 * time.Second
)

type Identity struct {
	PID     uint32 `json:"pid"`
	Created uint64 `json:"created_filetime,string"`
	Image   string `json:"image"`
}

type Write struct {
	Path          string    `json:"path"`
	At            time.Time `json:"at"`
	Process       Identity  `json:"process"`
	Operation     string    `json:"operation"`
	IdentityError string    `json:"identity_error,omitempty"`
}

type Result struct {
	Source  string    `json:"source"`
	Status  string    `json:"status"`
	Reason  string    `json:"reason,omitempty"`
	Process *Identity `json:"process,omitempty"`
	Writes  []Write   `json:"writes,omitempty"`
}

type native interface {
	start() error
	check() error
	close() error
}

type Monitor struct {
	mu          sync.Mutex
	roots       []string
	writes      []Write
	status      string
	reason      string
	since       time.Time
	window      time.Duration
	policyIssue string
	generation  uint64
	native      native
	changed     chan struct{}
}

func New(workDir string) *Monitor {
	m := &Monitor{status: "disabled", changed: make(chan struct{}, 1)}
	m.native = newNative(m, workDir)
	return m
}

func (m *Monitor) Status() Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Result{Source: SourceName, Status: m.status, Reason: m.reason}
}

func (m *Monitor) Counters() map[string]uint64 {
	if n, ok := m.native.(interface{ counters() map[string]uint64 }); ok {
		return n.counters()
	}
	return map[string]uint64{}
}

// RecentWrites returns a bounded diagnostic snapshot without making an attribution claim.
func (m *Monitor) RecentWrites() []Write {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := len(m.writes) - 20
	if start < 0 {
		start = 0
	}
	return append([]Write(nil), m.writes[start:]...)
}

// Configure resets the evidence epoch when watched roots or window change.
// Native capture starts only while at least one valid root is configured.
func (m *Monitor) Configure(roots []string, window time.Duration) {
	var normalized []string
	unique := map[string]bool{}
	issue := ""
	for _, raw := range roots {
		p := cleanPosixPath(raw)
		if p == "" {
			continue
		}
		if !isAllowedLinuxRoot(p) {
			issue = "unsupported_path"
			continue
		}
		p = canonicalizePath(p)
		if !isAllowedLinuxRoot(p) {
			issue = "unsupported_path"
			continue
		}
		if !unique[p] && len(normalized) < maxRoots+1 {
			normalized = append(normalized, p)
			unique[p] = true
		}
	}
	sort.Strings(normalized)
	if len(normalized) > maxRoots {
		issue = "root_capacity_exceeded"
	}
	if window > retention-10*time.Second {
		issue = "window_exceeds_retention"
	}

	m.mu.Lock()
	if strings.Join(m.roots, "\x00") == strings.Join(normalized, "\x00") &&
		m.window == window && m.policyIssue == issue {
		m.mu.Unlock()
		return
	}
	m.window = window
	m.generation++
	m.policyIssue = issue
	m.roots = normalized
	m.writes = nil
	m.since = time.Now()
	m.status = "starting"
	m.reason = ""
	if len(normalized) == 0 && issue == "" {
		m.status = "disabled"
	}
	if issue != "" && (len(normalized) > 0 || issue == "unsupported_path") {
		m.status = "unavailable"
		m.reason = issue
	}
	m.mu.Unlock()

	select {
	case m.changed <- struct{}{}:
	default:
	}
}

// Run owns the native fanotify session. Any collection failure clears buffered
// evidence and requires a fresh epoch before attribution can succeed again.
func (m *Monitor) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	defer func() {
		if err := m.native.close(); err != nil {
			m.fail("session_cleanup_failed")
		}
	}()
	var retry time.Time
	running := false
	for {
		m.mu.Lock()
		enabled := len(m.roots) > 0 && m.policyIssue == ""
		generation := m.generation
		state := m.status
		m.mu.Unlock()

		if running && (!enabled || state != "ready") && time.Now().After(retry) {
			if err := m.native.close(); err != nil {
				m.fail("session_cleanup_failed")
				retry = time.Now().Add(30 * time.Second)
			} else {
				running = false
				if state != "starting" && enabled {
					retry = time.Now().Add(30 * time.Second)
				}
			}
		}

		if enabled && !running && time.Now().After(retry) {
			m.mu.Lock()
			if generation != m.generation || len(m.roots) == 0 || m.policyIssue != "" {
				m.mu.Unlock()
				continue
			}
			m.status = "starting"
			m.reason = ""
			m.mu.Unlock()

			if err := m.native.start(); err != nil {
				m.fail("capture_start_failed: " + err.Error())
				retry = time.Now().Add(30 * time.Second)
				if err := m.native.close(); err != nil {
					m.fail("session_cleanup_failed")
					running = true
				}
			} else {
				m.mu.Lock()
				if generation != m.generation || m.status == "unavailable" {
					failed := m.status == "unavailable"
					m.mu.Unlock()
					if err := m.native.close(); err != nil {
						m.fail("session_cleanup_failed")
						running = true
					}
					if failed {
						retry = time.Now().Add(30 * time.Second)
					}
					continue
				}
				m.status = "ready"
				m.reason = ""
				m.since = time.Now()
				m.writes = nil
				m.mu.Unlock()
				running = true
			}
		}

		if running && m.Status().Status == "ready" {
			if err := m.native.check(); err != nil {
				m.fail("capture_health_failed: " + err.Error())
				retry = time.Time{}
			}
		}

		select {
		case <-ctx.Done():
			m.fail("capture_stopped")
			return
		case <-m.changed:
		case <-tick.C:
		}
	}
}

func (m *Monitor) fail(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status = "unavailable"
	m.reason = reason
	m.writes = nil
}

func cleanPosixPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, `/`)
	p = path.Clean(p)
	return p
}

func isAllowedLinuxRoot(p string) bool {
	return strings.HasPrefix(p, "/") && p != "/"
}

func pathWithinRoot(filePath, root string) bool {
	if filePath == root {
		return true
	}
	return strings.HasPrefix(filePath, root+"/")
}

func (m *Monitor) watched(p string) bool {
	return m.eventPath(p) != ""
}

func (m *Monitor) eventPath(raw string) string {
	p := cleanPosixPath(raw)
	if p == "" || !strings.HasPrefix(p, "/") {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, root := range m.roots {
		if pathWithinRoot(p, root) {
			return p
		}
	}
	return ""
}

func (m *Monitor) observe(w Write) {
	w.Path = m.eventPath(w.Path)
	if w.Path == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status != "ready" {
		return
	}
	cutoff := time.Now().Add(-retention)
	kept := m.writes[:0]
	for _, old := range m.writes {
		if old.At.After(cutoff) {
			kept = append(kept, old)
		}
	}
	m.writes = kept
	if len(m.writes) >= maxWrites {
		m.status = "unavailable"
		m.reason = "write_capacity_exceeded"
		m.writes = nil
		return
	}
	m.writes = append(m.writes, w)
}

// Lookup correlates every requested file modified/renamed since `since` with
// one unique process instance. Any gap, missing file write, unverified writer,
// or multiple distinct writers fails closed without returning a target.
func (m *Monitor) Lookup(paths []string, since time.Time) Result {
	if s := m.Status(); s.Status != "ready" {
		return s
	}
	if err := m.native.check(); err != nil {
		m.fail("capture_health_failed: " + err.Error())
	}

	var normalized []string
	if len(paths) <= maxObjects {
		normalized = make([]string, len(paths))
		for i, raw := range paths {
			normalized[i] = canonicalizePath(cleanPosixPath(raw))
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	r := Result{Source: SourceName, Status: m.status, Reason: m.reason}
	if m.status != "ready" {
		return r
	}
	r.Status = "unattributed"
	if since.Before(m.since) || since.Before(time.Now().Add(-retention)) {
		r.Reason = "capture_gap"
		return r
	}
	if len(paths) == 0 || len(paths) > maxObjects {
		r.Reason = "invalid_file_set"
		return r
	}

	var identity *Identity
	for _, target := range normalized {
		found := false
		for _, w := range m.writes {
			if w.Path != target || w.At.Before(since) {
				continue
			}
			found = true
			if len(r.Writes) < 100 {
				r.Writes = append(r.Writes, w)
			}
			if w.IdentityError != "" {
				r.Reason = w.IdentityError
				return r
			}
			if w.Process.PID <= 1 || w.Process.Created == 0 || w.Process.Image == "" {
				r.Reason = "writer_identity_unavailable"
				return r
			}
			if isProtectedSystemExe(w.Process.Image) {
				r.Reason = "protected_system_pid"
				return r
			}
			if identity != nil && *identity != w.Process {
				r.Status = "ambiguous"
				r.Reason = "multiple_writers"
				return r
			}
			p := w.Process
			identity = &p
		}
		if !found {
			r.Reason = "no_observed_write"
			return r
		}
	}
	r.Status = "attributed"
	r.Process = identity
	return r
}

func resolveCanonicalExistingPrefix(p string) string {
	if p == "" {
		return ""
	}
	// Resolve existing prefix symlinks while keeping missing leaf paths intact.
	cur := p
	var tail []string
	for cur != "" && cur != "/" {
		if resolved, err := canonicalPath(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return path.Clean(strings.Join(parts, "/"))
		}
		dir, base := path.Split(strings.TrimSuffix(cur, "/"))
		if base == "" {
			break
		}
		tail = append([]string{base}, tail...)
		cur = strings.TrimSuffix(dir, "/")
		if cur == "" && strings.HasPrefix(p, "/") {
			cur = "/"
		}
	}
	return filepath.ToSlash(p)
}

func canonicalizePath(p string) string {
	p = cleanPosixPath(p)
	if p == "" || !strings.HasPrefix(p, "/") {
		return p
	}
	return resolveCanonicalExistingPrefix(p)
}
