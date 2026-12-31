package comm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/alinksec/alinksec-agent/internal/scan"
	"github.com/alinksec/alinksec-agent/internal/upgrade"
	"google.golang.org/grpc/metadata"
)

type upgradeStream struct {
	onSend   func(*pb.Report)
	reports  []*pb.Report
	failAt   int
	attempts int
}

func (s *upgradeStream) Send(r *pb.Report) error {
	s.attempts++
	if s.failAt == s.attempts {
		return errors.New("connection lost")
	}
	if s.onSend != nil {
		s.onSend(r)
	}
	s.reports = append(s.reports, r)
	return nil
}
func (*upgradeStream) Recv() (*pb.Command, error)   { return nil, io.EOF }
func (*upgradeStream) Header() (metadata.MD, error) { return nil, nil }
func (*upgradeStream) Trailer() metadata.MD         { return nil }
func (*upgradeStream) CloseSend() error             { return nil }
func (*upgradeStream) Context() context.Context     { return context.Background() }
func (*upgradeStream) SendMsg(any) error            { return nil }
func (*upgradeStream) RecvMsg(any) error            { return io.EOF }

func upgradeResultClient(t *testing.T, success bool) *Client {
	t.Helper()
	work := t.TempDir()
	dir := filepath.Join(work, "upgrade", "results")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r := upgrade.Outcome{ID: strings.Repeat("b", 32), CommandID: "upgrade-command", Version: "test", Complete: true, Success: success, RolledBack: !success, Message: "durable result", Time: time.Now()}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, r.ID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	return &Client{workDir: work, state: &State{AgentID: "agent"}, dedup: newCmdDedup(1000), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestUpgradeResultReplaysAfterPartialSendAndReconnect(t *testing.T) {
	c := upgradeResultClient(t, false)
	stream := &upgradeStream{failAt: 2, onSend: func(r *pb.Report) {
		if r.GetHeartbeat() != nil {
			c.receiptsSupported.Store(true)
		}
	}}
	seen := map[string]string{}
	if err := c.sendUpgradeResults(stream, 0, seen); err == nil || len(seen) != 0 {
		t.Fatal("partial send consumed durable result")
	}
	firstID := stream.reports[0].ReportId
	stream.failAt = 0
	if err := c.sendUpgradeResults(stream, 0, seen); err != nil {
		t.Fatal(err)
	}
	if len(stream.reports) != 3 || stream.reports[1].ReportId != firstID || stream.reports[1].GetAck().GetStage() != pb.RptAck_FAILED || stream.reports[2].GetSecurityEvent().GetActionTaken() != "restored" {
		t.Fatal("failure/event replay changed identity or outcome")
	}
	if err := c.sendUpgradeResults(stream, 0, seen); err != nil || len(stream.reports) != 3 {
		t.Fatal("resent result repeatedly within one connection")
	}
	if err := c.sendUpgradeResults(stream, 0, map[string]string{}); err != nil || len(stream.reports) != 5 || stream.reports[3].ReportId != firstID {
		t.Fatal("reconnect did not replay stable reports")
	}
	replayed := c.handleCommand(&pb.Command{CmdId: "upgrade-command", Payload: &pb.Command_AgentUpgrade{AgentUpgrade: &pb.CmdAgentUpgrade{}}}, nil, context.Background())
	if len(replayed) != 1 || replayed[0].GetStage() != pb.RptAck_FAILED {
		t.Fatal("completed upgrade ran again")
	}
}

func TestUpgradeSuccessIsFinalOnlyFromPersistentOutcome(t *testing.T) {
	c := upgradeResultClient(t, true)
	s := &upgradeStream{}
	if err := c.sendUpgradeResults(s, 0, map[string]string{}); err != nil || len(s.reports) != 1 || s.reports[0].GetAck().GetStage() != pb.RptAck_DONE {
		t.Fatal("confirmed success not reported")
	}
	c.dedup.Put("upgrade-command", &pb.RptAck{Stage: pb.RptAck_RECEIVED})
	if c.dedup.Get("upgrade-command").GetStage() != pb.RptAck_DONE {
		t.Fatal("asynchronous accepted ACK overwrote terminal result")
	}
}

func TestUpgradeResultRetriesOnOpenConnectionUntilReceiptConfirmed(t *testing.T) {
	oldInterval := upgradeReceiptRetryInterval
	upgradeReceiptRetryInterval = 20 * time.Millisecond
	defer func() { upgradeReceiptRetryInterval = oldInterval }()

	c := upgradeResultClient(t, true)
	s := &upgradeStream{}
	seen := map[string]string{}
	if err := c.sendUpgradeResults(s, 0, seen); err != nil || len(s.reports) != 1 {
		t.Fatalf("expected initial send: err=%v reports=%d", err, len(s.reports))
	}
	if !s.reports[0].GetReliable() {
		t.Fatal("upgrade success ACK did not request a receipt")
	}
	reportID := s.reports[0].ReportId

	// Without ReportReceipt, after retry interval passes, resend on the same open stream with same ReportId.
	time.Sleep(30 * time.Millisecond)
	if err := c.sendUpgradeResults(s, 0, seen); err != nil || len(s.reports) != 2 || s.reports[1].ReportId != reportID {
		t.Fatalf("expected open-connection retry with stable ReportId: err=%v reports=%d", err, len(s.reports))
	}

	// Once ReportReceipt arrives, stop resending even after retry interval elapses.
	c.noteReportReceipt(reportID)
	time.Sleep(30 * time.Millisecond)
	if err := c.sendUpgradeResults(s, 0, seen); err != nil || len(s.reports) != 2 {
		t.Fatalf("unexpected resend after durable receipt: err=%v reports=%d", err, len(s.reports))
	}
}

func TestUpgradeReportsRequestIndependentReceipts(t *testing.T) {
	c := upgradeResultClient(t, false)
	stream := &upgradeStream{}
	if err := c.sendUpgradeResults(stream, 0, map[string]string{}); err != nil || len(stream.reports) != 2 {
		t.Fatalf("expected rollback ACK and alert, err=%v", err)
	}
	ack, event := stream.reports[0], stream.reports[1]
	if !ack.GetReliable() || !event.GetReliable() || ack.GetReportId() == event.GetReportId() {
		t.Fatal("each upgrade report must request its own durable receipt")
	}
	c.noteReportReceipt(ack.GetReportId())
	for i := 0; i < 4096; i++ {
		c.noteReportReceipt(newUUID())
	}
	if err := c.sendUpgradeResults(stream, 0, map[string]string{}); err != nil || len(stream.reports) != 3 ||
		stream.reports[2].GetReportId() != event.GetReportId() {
		t.Fatalf("reconnect should replay only the unconfirmed alert, err=%v", err)
	}
	c.noteReportReceipt(event.GetReportId())
	if err := c.sendUpgradeResults(stream, 0, map[string]string{}); err != nil || len(stream.reports) != 3 {
		t.Fatalf("confirmed reports should not be replayed, err=%v", err)
	}
}

func TestUpgradeRefusesLegacyCommandAndUnsupportedSupervisor(t *testing.T) {
	for _, contracts := range [][2]uint32{{0, 1}, {1, 0}, {1, 2}} {
		t.Run(string(rune('a'+contracts[0]*3+contracts[1])), func(t *testing.T) {
			c := &Client{workDir: t.TempDir(), dedup: newCmdDedup(1000), upgradeContract: contracts[0]}
			acks := c.handleCommand(&pb.Command{CmdId: "unsupported", Payload: &pb.Command_AgentUpgrade{AgentUpgrade: &pb.CmdAgentUpgrade{ExecutionContract: contracts[1]}}}, nil, context.Background())
			if len(acks) != 2 || acks[1].GetStage() != pb.RptAck_FAILED {
				t.Fatal("unsupported upgrade was accepted")
			}
			if _, err := os.Stat(filepath.Join(c.workDir, "upgrade")); !os.IsNotExist(err) {
				t.Fatal("unsupported upgrade changed disk state")
			}
		})
	}
}

func TestReconnectAdvertisesUpgradeCapabilityBeforeBacklog(t *testing.T) {
	for _, source := range []string{"pending", "offline"} {
		t.Run(source, func(t *testing.T) {
			c := reportTestClient(t)
			c.workDir = t.TempDir()
			c.cfg = &config.Config{HeartbeatInterval: time.Hour, DrainRatePerSec: 1}
			c.state = &State{AgentID: "agent"}
			c.upgradeContract = 1
			backlog := securityReport("backlog-before-upgrade")
			if source == "pending" {
				c.pendingReports <- backlog
			} else if err := c.queue.Push(backlog); err != nil {
				t.Fatal(err)
			}
			// Disconnect while draining, after the first report was accepted.
			stream := &upgradeStream{failAt: 2, onSend: func(r *pb.Report) {
				if r.GetHeartbeat() != nil {
					c.receiptsSupported.Store(true)
				}
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := c.sendLoop(ctx, stream, make(chan *pb.Report), 0); err == nil {
				t.Fatal("missing backlog transport failure")
			}
			if len(stream.reports) != 1 || stream.reports[0].GetHeartbeat().GetUpgradeContract() != 1 || stream.reports[0].GetHeartbeat().GetWeakPasswordContract() != scan.WeakPasswordContract() {
				t.Fatalf("first report did not establish upgrade capability: %v", stream.reports)
			}
			remaining, err := c.queue.PopAll()
			if err != nil || len(remaining) != 1 || remaining[0].GetReportId() != backlog.GetReportId() {
				t.Fatalf("heartbeat ordering lost failed backlog: %v, %v", remaining, err)
			}
		})
	}
}

func TestUpgradeRollbackRetryIsNotATerminalFailure(t *testing.T) {
	c := upgradeResultClient(t, false)
	results, err := upgrade.Outcomes(c.workDir)
	if err != nil || len(results) != 1 {
		t.Fatal("missing result fixture", err)
	}
	r := results[0]
	save := func() {
		t.Helper()
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(c.workDir, "upgrade", "results", r.ID+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	r.Complete, r.RolledBack, r.Message = false, false, "restart requires attention"
	save()
	stream := &upgradeStream{}
	seen := map[string]string{}
	if err := c.sendUpgradeResults(stream, 0, seen); err != nil || len(stream.reports) != 2 {
		t.Fatal("missing intermediate reports", err)
	}
	if stream.reports[0].GetAck().GetStage() != pb.RptAck_RECEIVED || stream.reports[1].GetSecurityEvent().GetActionTaken() != "alert_only" {
		t.Fatal("retryable rollback failure must alert without closing the command")
	}
	retry := &pb.Command{CmdId: r.CommandID, Payload: &pb.Command_AgentUpgrade{AgentUpgrade: &pb.CmdAgentUpgrade{}}}
	if a := c.handleCommand(retry, nil, context.Background()); len(a) != 1 || a[0].Stage != pb.RptAck_RECEIVED {
		t.Fatal("pending rollback replay became terminal")
	}
	for _, report := range stream.reports {
		c.noteReportReceipt(report.ReportId)
	}
	r.Complete, r.RolledBack, r.Message = true, true, "previous Agent restored"
	save()
	if err := c.sendUpgradeResults(stream, 0, seen); err != nil || len(stream.reports) != 4 {
		t.Fatal("final reports suppressed by intermediate receipts", err)
	}
	if stream.reports[2].GetAck().GetStage() != pb.RptAck_FAILED || stream.reports[3].GetSecurityEvent().GetActionTaken() != "restored" ||
		c.dedup.Get(r.CommandID).GetMessage() != r.Message {
		t.Fatal("final rollback outcome lost")
	}
}
