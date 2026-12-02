package proctrace

import (
	"context"
	"sync"
	"time"
)

const defaultEventQueueCap = 512

// Event represents a kernel-reported process execution event.
type Event struct {
	PID       int32
	PPID      int32
	Image     string
	Timestamp time.Time
	Source    string
}

// Status reports the active process monitoring backend and explicit degradation/drop state.
type Status struct {
	Backend        string `json:"backend"`
	State          string `json:"state"`
	Reason         string `json:"reason"`
	EventsReceived uint64 `json:"events_received"`
	EventsDropped  uint64 `json:"events_dropped"`
	QueueDropped   uint64 `json:"queue_dropped"`
}

type nativeRunner interface {
	run(ctx context.Context, m *Monitor)
}

// Monitor consumes platform kernel process events when permitted and degrades explicitly
// to polling fallback when kernel tracing is unavailable or overflows.
type Monitor struct {
	runner nativeRunner
	events chan Event
	rescan chan struct{}

	mu     sync.Mutex
	status Status
}

// New constructs a process event monitor backed by the native platform collector.
func New(workDir string) *Monitor {
	return newWithRunner(newNative(workDir), defaultEventQueueCap)
}

func newWithRunner(runner nativeRunner, queueCap int) *Monitor {
	if queueCap < 1 {
		queueCap = defaultEventQueueCap
	}
	return &Monitor{
		runner: runner,
		events: make(chan Event, queueCap),
		rescan: make(chan struct{}, 1),
		status: Status{
			Backend: "polling_only",
			State:   "fallback_polling",
			Reason:  "starting",
		},
	}
}

// Run executes the underlying kernel event loop until ctx is cancelled or the backend falls back.
func (m *Monitor) Run(ctx context.Context) {
	if m == nil || m.runner == nil {
		return
	}
	m.runner.run(ctx, m)
}

// Events yields real-time kernel process execution events.
func (m *Monitor) Events() <-chan Event { return m.events }

// Rescan signals the EDR consumer to run an immediate polling reconciliation pass after drops.
func (m *Monitor) Rescan() <-chan struct{} { return m.rescan }

// Status returns a thread-safe snapshot of monitor health and drop counts.
func (m *Monitor) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *Monitor) setState(backend, state, reason string) {
	m.mu.Lock()
	m.status.Backend = backend
	m.status.State = state
	m.status.Reason = reason
	m.mu.Unlock()
}

func (m *Monitor) emit(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	m.mu.Lock()
	m.status.EventsReceived++
	m.mu.Unlock()

	select {
	case m.events <- ev:
	default:
		m.mu.Lock()
		m.status.QueueDropped++
		if m.status.State != "fallback_polling" {
			m.status.State = "degraded"
			m.status.Reason = "queue_overflow"
		}
		m.mu.Unlock()
		m.signalRescan()
	}
}

func (m *Monitor) recordKernelDrop(count uint64, reason string) {
	if count == 0 {
		count = 1
	}
	m.mu.Lock()
	m.status.EventsDropped += count
	if m.status.State != "fallback_polling" {
		m.status.State = "degraded"
		m.status.Reason = reason
	}
	m.mu.Unlock()
	m.signalRescan()
}

func (m *Monitor) signalRescan() {
	select {
	case m.rescan <- struct{}{}:
	default:
	}
}
