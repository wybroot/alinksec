package linuxtrace

import (
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

type healthy struct{}

func (healthy) start() error { return nil }
func (healthy) check() error { return nil }
func (healthy) close() error { return nil }

func readyMonitor() *Monitor {
	return &Monitor{roots: []string{"/data"}, native: healthy{}, status: "ready", since: time.Now().Add(-time.Minute)}
}

func buildFanotifyFixtureEvent(mask uint64, pid int32, fsid [2]int32, handleType int32, handle []byte, name string, pidfd *int32) []byte {
	var info []byte

	// DFID_NAME info record
	nameBytes := append([]byte(name), 0)
	dfidLen := fanInfoFIDMinLen + len(handle) + len(nameBytes)
	dfid := make([]byte, dfidLen)
	dfid[0] = fanInfoTypeDFIDName
	binary.LittleEndian.PutUint16(dfid[2:4], uint16(dfidLen))
	binary.LittleEndian.PutUint32(dfid[4:8], uint32(fsid[0]))
	binary.LittleEndian.PutUint32(dfid[8:12], uint32(fsid[1]))
	binary.LittleEndian.PutUint32(dfid[12:16], uint32(len(handle)))
	binary.LittleEndian.PutUint32(dfid[16:20], uint32(handleType))
	copy(dfid[20:20+len(handle)], handle)
	copy(dfid[20+len(handle):], nameBytes)
	info = append(info, dfid...)

	if pidfd != nil {
		p := make([]byte, fanInfoPIDFDLen)
		p[0] = fanInfoTypePIDFD
		binary.LittleEndian.PutUint16(p[2:4], fanInfoPIDFDLen)
		binary.LittleEndian.PutUint32(p[4:8], uint32(*pidfd))
		info = append(info, p...)
	}

	totalLen := fanEventMetadataLen + len(info)
	buf := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(totalLen))
	buf[4] = fanEventVersion
	binary.LittleEndian.PutUint16(buf[6:8], fanEventMetadataLen)
	binary.LittleEndian.PutUint64(buf[8:16], mask)
	binary.LittleEndian.PutUint32(buf[16:20], 0xffffffff) // FAN_NOFD
	binary.LittleEndian.PutUint32(buf[20:24], uint32(pid))
	copy(buf[fanEventMetadataLen:], info)
	return buf
}

func TestParseFanotifyBufferAndProcStat(t *testing.T) {
	pidfd := int32(17)
	ev1 := buildFanotifyFixtureEvent(0x02, 4321, [2]int32{10, 20}, 1, []byte{1, 2, 3, 4}, "decoy.txt", &pidfd)
	nopidfd := int32(-1)
	ev2 := buildFanotifyFixtureEvent(fanMaskMoveTo, 9999, [2]int32{10, 20}, 1, []byte{5, 6, 7, 8}, "decoy.txt.locked", &nopidfd)
	overflow := make([]byte, fanEventMetadataLen)
	binary.LittleEndian.PutUint32(overflow[0:4], fanEventMetadataLen)
	overflow[4] = fanEventVersion
	binary.LittleEndian.PutUint16(overflow[6:8], fanEventMetadataLen)
	binary.LittleEndian.PutUint64(overflow[8:16], fanMaskQOverflow)
	binary.LittleEndian.PutUint32(overflow[16:20], 0xffffffff)

	combined := append(append(ev1, ev2...), overflow...)
	parsed, err := parseFanotifyBuffer(combined)
	if err != nil {
		t.Fatalf("parseFanotifyBuffer failed: %v", err)
	}
	if len(parsed) != 3 {
		t.Fatalf("got %d events, want 3", len(parsed))
	}
	if !parsed[0].HasDFID || parsed[0].Name != "decoy.txt" || !parsed[0].HasPIDFD || parsed[0].PIDFD != 17 || parsed[0].PID != 4321 {
		t.Fatalf("unexpected event 0: %+v", parsed[0])
	}
	if parsed[1].Name != "decoy.txt.locked" || parsed[1].PIDFD != -1 || fanOperation(parsed[1].Mask) != "rename" {
		t.Fatalf("unexpected event 1: %+v", parsed[1])
	}
	if parsed[2].Mask&fanMaskQOverflow == 0 {
		t.Fatalf("expected overflow flag in event 2: %+v", parsed[2])
	}

	if _, err := parseFanotifyBuffer(ev1[:10]); err == nil {
		t.Fatal("expected error for truncated buffer")
	}

	// Process comm containing spaces and nested parentheses must still parse field 22.
	statLine := "4321 (evil (worker) v2) R 1 4321 4321 0 -1 4194304 100 0 0 0 1 0 0 0 20 0 1 0 987654321 1024 10 18446744073709551615"
	st, err := parseProcStatStartTime(statLine)
	if err != nil || st != 987654321 {
		t.Fatalf("parseProcStatStartTime got (%d, %v), want 987654321", st, err)
	}
}

func TestConcurrentConfigurePolicyAndEvidence(t *testing.T) {
	m := New(t.TempDir())
	m.native = healthy{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		for range 100 {
			m.Configure([]string{"/data"}, 10*time.Second)
			m.Configure(nil, 10*time.Second)
		}
	}()
	go func() {
		defer workers.Done()
		for range 100 {
			m.observe(Write{Path: "/data/one", At: time.Now(), Process: Identity{PID: 100, Created: 500, Image: "/usr/bin/writer"}})
		}
	}()
	go func() {
		defer workers.Done()
		for range 100 {
			r := m.Lookup([]string{"/data/one"}, time.Now().Add(-time.Second))
			if r.Status == "attributed" && r.Process == nil {
				t.Error("attribution without process identity")
			}
			_ = m.RecentWrites()
		}
	}()
	workers.Wait()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not stop")
	}
}

func TestEvidenceRequiresEveryFileAndOneProcessInstance(t *testing.T) {
	now := time.Now()
	since := now.Add(-time.Second)
	p := Identity{PID: 100, Created: 500, Image: "/usr/bin/writer"}
	m := readyMonitor()
	m.observe(Write{Path: "/data/one", At: now, Process: p, Operation: "write"})
	if r := m.Lookup([]string{"/data/one"}, since); r.Status != "attributed" || *r.Process != p {
		t.Fatalf("exact write = %+v", r)
	}
	if r := m.Lookup([]string{"/data/one", "/data/two"}, since); r.Reason != "no_observed_write" {
		t.Fatalf("missing write = %+v", r)
	}
	reused := p
	reused.Created++
	m.observe(Write{Path: "/data/one", At: now, Process: reused, Operation: "write"})
	if r := m.Lookup([]string{"/data/one"}, since); r.Status != "ambiguous" || r.Reason != "multiple_writers" {
		t.Fatalf("PID reuse = %+v", r)
	}
}

func TestGapsStaleUnknownProtectedAndCapacityNeverAttribute(t *testing.T) {
	p := Identity{PID: 100, Created: 500, Image: "/usr/bin/writer"}
	now := time.Now()
	for _, reason := range []string{"fanotify_queue_overflow", "capture_stopped"} {
		m := readyMonitor()
		m.observe(Write{Path: "/data/file", At: now, Process: p})
		m.fail(reason)
		if r := m.Lookup([]string{"/data/file"}, now.Add(-time.Second)); r.Status != "unavailable" || r.Process != nil {
			t.Fatalf("%s: %+v", reason, r)
		}
	}

	m := readyMonitor()
	m.observe(Write{Path: "/data/file", At: now.Add(-time.Minute), Process: p})
	if r := m.Lookup([]string{"/data/file"}, now.Add(-time.Second)); r.Status == "attributed" {
		t.Fatal("stale observation attributed")
	}
	if r := m.Lookup([]string{"/data/file"}, now.Add(-2*time.Minute)); r.Reason != "capture_gap" {
		t.Fatalf("gap = %+v", r)
	}
	m.observe(Write{Path: "/data/file", At: now, Process: Identity{PID: 101}, IdentityError: "writer_exited_or_nopidfd"})
	if r := m.Lookup([]string{"/data/file"}, now.Add(-time.Second)); r.Reason != "writer_exited_or_nopidfd" {
		t.Fatalf("unknown writer = %+v", r)
	}

	m = readyMonitor()
	m.observe(Write{Path: "/data/init_file", At: now, Process: Identity{PID: 200, Created: 1, Image: "/lib/systemd/systemd"}})
	if r := m.Lookup([]string{"/data/init_file"}, now.Add(-time.Second)); r.Reason != "protected_system_pid" || r.Status == "attributed" {
		t.Fatalf("protected system exe must not attribute: %+v", r)
	}

	m = readyMonitor()
	for range maxWrites + 1 {
		m.observe(Write{Path: "/data/file", At: now, Process: p})
	}
	if r := m.Lookup([]string{"/data/file"}, now.Add(-time.Second)); r.Reason != "write_capacity_exceeded" {
		t.Fatalf("overflow = %+v", r)
	}
}

func TestPolicyRootsAndRetentionBoundaries(t *testing.T) {
	m := New(t.TempDir())
	m.Configure([]string{"/data"}, 10*time.Second)
	if !m.watched("/data/file") || m.watched("/database/file") {
		t.Fatal("path boundary mismatch")
	}
	m.Configure([]string{"/"}, 10*time.Second)
	if m.Status().Status != "unavailable" || m.Status().Reason != "unsupported_path" {
		t.Fatalf("root '/' should fail closed: %+v", m.Status())
	}
	m.Configure([]string{"/data"}, time.Hour)
	if m.Status().Reason != "window_exceeds_retention" {
		t.Fatal("long window accepted")
	}
	m.Configure(nil, 10*time.Second)
	if m.Status().Status != "disabled" {
		t.Fatal("disable failed")
	}
}
