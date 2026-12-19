package comm

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/alinksec/alinksec-agent/internal/resources"
	"github.com/alinksec/alinksec-agent/internal/virusscan"
)

func TestResourcePressureKeepsControlAndOfflineEvents(t *testing.T) {
	c := reportTestClient(t)
	c.state = &State{AgentID: "resource-test"}
	c.cfg = &config.Config{HeartbeatInterval: 10 * time.Millisecond, DrainRatePerSec: 1000}
	c.resources = resources.New(resources.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	reads := 0
	trims := 0
	c.monitorResources(ctx, time.Millisecond, func(context.Context) (resources.Sample, error) {
		reads++
		if reads == 3 {
			cancel()
		}
		if reads == 2 {
			return resources.Sample{At: time.Now()}, errors.New("sampler unavailable")
		}
		return resources.Sample{At: time.Now(), CPUSeconds: 1, RSSBytes: 120 << 20}, nil
	}, func() { trims++ })
	if trims != 1 || c.resources.State().Factor != 8 {
		t.Fatal("missing pressure and bounded reclamation")
	}
	reports, err := c.queue.PopAll()
	if err != nil || len(reports) != 3 {
		t.Fatalf("resource events not durable: %d %v", len(reports), err)
	}
	for _, r := range reports {
		if r.GetSecurityEvent().GetRuleId() != "agent-resources" {
			t.Fatal("wrong event")
		}
	}
	if !c.beginBulk() {
		t.Fatal("bulk slot")
	}
	for _, acks := range [][]*pb.RptAck{
		c.executeCommand(&pb.Command{CmdId: "collect", Payload: &pb.Command_CollectNow{CollectNow: &pb.CmdCollectNow{}}}, make(chan *pb.Report), context.Background()),
		c.executeBaselineCheck(&pb.CmdBaselineCheck{}, &pb.RptAck{CmdId: "baseline"}),
		c.executeVulnScan(&pb.CmdVulnScan{ExecutionContract: 1}, &pb.RptAck{CmdId: "vuln"}),
		c.executeVirusScan(&pb.CmdVirusScan{}, &pb.RptAck{CmdId: "virus"}),
	} {
		if len(acks) != 2 || acks[1].Stage != pb.RptAck_FAILED || acks[1].Code != 2 {
			t.Fatal("overlapping bulk work accepted")
		}
	}
	// sendLoop has its own clock and does not acquire the occupied bulk slot.
	c.cfg.DrainRatePerSec = 1
	for _, id := range []string{"backlog-a", "backlog-b", "backlog-c"} {
		if err := c.queue.Push(securityReport(id)); err != nil {
			t.Fatal(err)
		}
	}
	stream := &upgradeStream{onSend: func(r *pb.Report) {
		if r.GetHeartbeat() != nil {
			c.receiptsSupported.Store(true)
		}
	}}
	sctx, stop := context.WithTimeout(context.Background(), 160*time.Millisecond)
	defer stop()
	_ = c.sendLoop(sctx, stream, make(chan *pb.Report), 0)
	heartbeats := 0
	for _, r := range stream.reports {
		if r.GetHeartbeat() != nil {
			heartbeats++
		}
	}
	if heartbeats < 2 {
		t.Fatal("resource pressure stopped heartbeat")
	}
	if remaining, err := c.queue.PopAll(); err != nil || len(remaining) != 3 {
		t.Fatalf("unacknowledged backlog was removed: %d %v", len(remaining), err)
	}
	c.collectPaused.Store(true)
	if c.buildHeartbeat().GetHeartbeat() == nil {
		t.Fatal("pause stopped control")
	}
	if hb := c.buildHeartbeat().GetHeartbeat(); hb.GetFileWatchContract() != 0 || hb.GetFileWatchStatus() != "" {
		t.Fatal("absent guard advertised native file coverage")
	}
}

func TestQueueCompactionContentionDoesNotBlockHeartbeat(t *testing.T) {
	c := reportTestClient(t)
	c.state = &State{AgentID: "resource-test"}
	c.cfg = &config.Config{HeartbeatInterval: 10 * time.Millisecond, DrainRatePerSec: 1}
	stream := &upgradeStream{onSend: func(r *pb.Report) {
		if r.GetHeartbeat() != nil {
			c.receiptsSupported.Store(true)
		}
	}}
	c.queue.mu.Lock()
	defer c.queue.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 130*time.Millisecond)
	defer cancel()
	_ = c.sendLoop(ctx, stream, make(chan *pb.Report), 0)
	n := 0
	for _, r := range stream.reports {
		if r.GetHeartbeat() != nil {
			n++
		}
	}
	if n < 2 {
		t.Fatal("queue compaction mutex blocked heartbeat")
	}
}

func TestResourceMetricsDoNotPublishUnknownCPUAsZero(t *testing.T) {
	for _, s := range []resources.State{{Factor: 2}, {Factor: 1, SamplingOK: true}} {
		for _, m := range resourceMetrics(s) {
			if m.Name == "alinksec_agent_cpu_percent_single_core" {
				t.Fatal("unprimed CPU looked measured")
			}
		}
	}
}

func TestReplayCachesPruneExpiredIdentities(t *testing.T) {
	c := upgradeResultClient(t, true)
	seen := map[string]string{"expired": "old"}
	if err := c.sendUpgradeResults(&upgradeStream{}, 0, seen); err != nil || len(seen) != 1 || seen["expired"] != "" {
		t.Fatalf("upgrade identity retention: %v %v", seen, err)
	}
	seen = map[string]string{"expired": "old"}
	if err := c.sendIsolationResults(&upgradeStream{}, 0, seen); err != nil || len(seen) != 0 {
		t.Fatalf("isolation identity retention: %v %v", seen, err)
	}
}

func TestManualPauseAndResumePublishResourceStateAndMetric(t *testing.T) {
	c := reportTestClient(t)
	c.state = &State{AgentID: "pause-test"}
	c.cfg = &config.Config{HeartbeatInterval: 10 * time.Millisecond, DrainRatePerSec: 1000}
	c.resources = resources.New(resources.Config{})

	pauseAcks := c.executeCommand(&pb.Command{
		CmdId:   "cmd-pause",
		Payload: &pb.Command_AgentControl{AgentControl: &pb.CmdAgentControl{Action: pb.CmdAgentControl_PAUSE_COLLECT}},
	}, make(chan *pb.Report), context.Background())
	if len(pauseAcks) != 2 || pauseAcks[1].GetStage() != pb.RptAck_DONE || !c.collectPaused.Load() {
		t.Fatalf("pause command failed: %+v paused=%v", pauseAcks, c.collectPaused.Load())
	}

	resumeAcks := c.executeCommand(&pb.Command{
		CmdId:   "cmd-resume",
		Payload: &pb.Command_AgentControl{AgentControl: &pb.CmdAgentControl{Action: pb.CmdAgentControl_RESUME_COLLECT}},
	}, make(chan *pb.Report), context.Background())
	if len(resumeAcks) != 2 || resumeAcks[1].GetStage() != pb.RptAck_DONE || c.collectPaused.Load() {
		t.Fatalf("resume command failed: %+v paused=%v", resumeAcks, c.collectPaused.Load())
	}

	reports, err := c.queue.PopAll()
	if err != nil || len(reports) != 2 {
		t.Fatalf("expected 2 durable resource events, got %d err=%v", len(reports), err)
	}
	var p1, p2 map[string]any
	if err := json.Unmarshal([]byte(reports[0].GetSecurityEvent().GetDetail()), &p1); err != nil {
		t.Fatalf("decode pause event: %v", err)
	}
	if err := json.Unmarshal([]byte(reports[1].GetSecurityEvent().GetDetail()), &p2); err != nil {
		t.Fatalf("decode resume event: %v", err)
	}
	if reports[0].GetSecurityEvent().GetRuleId() != "agent-resources" || reports[0].GetSecurityEvent().GetActionTaken() != "manual_pause_changed" {
		t.Fatalf("unexpected pause event metadata: %+v", reports[0].GetSecurityEvent())
	}
	if p1["manual_paused"] != true || p2["manual_paused"] != false {
		t.Fatalf("expected manual_paused true -> false, got %v -> %v", p1["manual_paused"], p2["manual_paused"])
	}

	foundPaused := -1.0
	for _, m := range resourceMetricsWithPause(resources.State{Factor: 1, SamplingOK: true}, true) {
		if m.Name == "alinksec_agent_collect_paused" {
			foundPaused = m.Value
		}
	}
	if foundPaused != 1.0 {
		t.Fatalf("expected alinksec_agent_collect_paused=1, got %v", foundPaused)
	}

	// BKL-028 / BKL-029 / BKL-016: runtime resource metrics include offline queue, workdir budget, and quarantine reconcile counters.
	qs := &QueueStats{Bytes: 2 << 20, BulkEvicted: 3, StandardEvicted: 1, CapacityRejected: 2}
	wu := &WorkdirUsage{TotalBytes: 42 << 20, HardLimitBytes: 480 << 20, BudgetRejects: 1}
	qr := &virusscan.ReconcileReport{ScannedObjects: 3, ReviewRequired: 2, CorruptMeta: 1}
	metrics := map[string]float64{}
	for _, m := range resourceMetricsWithRuntime(resources.State{Factor: 1, SamplingOK: true}, false, qs, wu, qr) {
		metrics[m.Name] = m.Value
	}
	if metrics["alinksec_agent_queue_bytes"] != float64(2<<20) ||
		metrics["alinksec_agent_queue_evicted_total"] != 4 ||
		metrics["alinksec_agent_queue_rejected_total"] != 2 ||
		metrics["alinksec_agent_workdir_bytes"] != float64(42<<20) ||
		metrics["alinksec_agent_workdir_budget_rejects_total"] != 1 ||
		metrics["alinksec_agent_quarantine_review_required"] != 2 ||
		metrics["alinksec_agent_quarantine_corrupt_meta"] != 1 {
		t.Fatalf("unexpected runtime queue/workdir/quarantine metrics: %+v", metrics)
	}
}
