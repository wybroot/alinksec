package proctrace

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func buildTestProcExecMsg(pid, tgid uint32) []byte {
	const bodyLen = cnMsgHdrLen + 24
	const totalLen = nlmsgHdrLen + bodyLen
	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], totalLen)
	binary.LittleEndian.PutUint16(pkt[4:6], nlmsgDone)
	cn := pkt[nlmsgHdrLen:]
	binary.LittleEndian.PutUint32(cn[0:4], cnIdxProc)
	binary.LittleEndian.PutUint32(cn[4:8], cnValProc)
	binary.LittleEndian.PutUint16(cn[16:18], 24)
	pe := cn[cnMsgHdrLen:]
	binary.LittleEndian.PutUint32(pe[0:4], procEventExec)
	binary.LittleEndian.PutUint32(pe[16:20], pid)
	binary.LittleEndian.PutUint32(pe[20:24], tgid)
	return pkt
}

func buildTestProcAckMsg(errCode uint32) []byte {
	const bodyLen = cnMsgHdrLen + 20
	const totalLen = nlmsgHdrLen + bodyLen
	pkt := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(pkt[0:4], totalLen)
	binary.LittleEndian.PutUint16(pkt[4:6], nlmsgDone)
	cn := pkt[nlmsgHdrLen:]
	binary.LittleEndian.PutUint32(cn[0:4], cnIdxProc)
	binary.LittleEndian.PutUint32(cn[4:8], cnValProc)
	binary.LittleEndian.PutUint16(cn[16:18], 20)
	pe := cn[cnMsgHdrLen:]
	binary.LittleEndian.PutUint32(pe[0:4], procEventNone)
	binary.LittleEndian.PutUint32(pe[16:20], errCode)
	return pkt
}

func TestBuildAndParseProcConnectorPacket(t *testing.T) {
	op := buildProcConnectorOp(1234, 7, procCnMcastListen)
	if len(op) != 40 {
		t.Fatalf("unexpected op len %d", len(op))
	}
	if binary.LittleEndian.Uint32(op[0:4]) != 40 || binary.LittleEndian.Uint32(op[36:40]) != procCnMcastListen {
		t.Fatalf("unexpected control op payload")
	}

	now := time.Unix(1700000000, 0)
	// Combine ACK(0) + two EXEC events in a single netlink recv buffer.
	var buf []byte
	buf = append(buf, buildTestProcAckMsg(0)...)
	buf = append(buf, buildTestProcExecMsg(4321, 4320)...)
	buf = append(buf, buildTestProcExecMsg(5555, 0)...)
	events, ackErr, isAck := parseProcConnectorPacket(buf, now)
	if !isAck || ackErr != 0 {
		t.Fatalf("expected ackErr=0 isAck=true, got err=%d isAck=%v", ackErr, isAck)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 exec events, got %d", len(events))
	}
	if events[0].PID != 4320 || events[1].PID != 5555 || events[0].Source != "netlink_proc" {
		t.Fatalf("unexpected parsed events: %+v", events)
	}

	// Permission denied ACK (EPERM = 1).
	_, ackErr, isAck = parseProcConnectorPacket(buildTestProcAckMsg(1), now)
	if !isAck || ackErr != 1 {
		t.Fatalf("expected ackErr=1, got err=%d isAck=%v", ackErr, isAck)
	}

	// Truncated packet must not panic and returns empty.
	events, _, _ = parseProcConnectorPacket([]byte{1, 2, 3}, now)
	if len(events) != 0 {
		t.Fatalf("expected 0 events for truncated packet, got %d", len(events))
	}
}

type mockRunner struct {
	fn func(ctx context.Context, m *Monitor)
}

func (r mockRunner) run(ctx context.Context, m *Monitor) { r.fn(ctx, m) }

func TestMonitorLifecycleAndDegradation(t *testing.T) {
	emitted := make(chan struct{})
	m := newWithRunner(mockRunner{fn: func(ctx context.Context, m *Monitor) {
		m.setState("netlink_proc", "event_active", "")
		m.emit(Event{PID: 100, Source: "netlink_proc"})
		// Queue capacity is 1, so 2nd emit before drain triggers queue_overflow.
		m.emit(Event{PID: 101, Source: "netlink_proc"})
		m.recordKernelDrop(3, "netlink_buffer_overflow")
		close(emitted)
		<-ctx.Done()
	}}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()

	select {
	case <-emitted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mock runner")
	}

	select {
	case ev := <-m.Events():
		if ev.PID != 100 {
			t.Fatalf("expected PID 100, got %d", ev.PID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event")
	}

	select {
	case <-m.Rescan():
	case <-time.After(2 * time.Second):
		t.Fatal("expected rescan signal on drop/overflow")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := m.Status()
		if st.EventsDropped == 3 && st.QueueDropped == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := m.Status()
	if st.State != "degraded" || st.Reason != "netlink_buffer_overflow" || st.EventsReceived != 2 || st.EventsDropped != 3 || st.QueueDropped != 1 {
		t.Fatalf("unexpected monitor status: %+v", st)
	}
	cancel()
	<-done

	// Fallback permission denied test.
	fb := newWithRunner(mockRunner{fn: func(ctx context.Context, m *Monitor) {
		m.setState("etw_kernel_process", "fallback_polling", "etw_access_denied")
		<-ctx.Done()
	}}, 4)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { defer close(done2); fb.Run(ctx2) }()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fb.Status().Reason == "etw_access_denied" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st2 := fb.Status(); st2.State != "fallback_polling" || st2.Reason != "etw_access_denied" {
		t.Fatalf("unexpected fallback status: %+v", st2)
	}
	cancel2()
	<-done2
}
