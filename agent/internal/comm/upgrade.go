package comm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/alinksec/alinksec-agent/internal/upgrade"
)

const (
	upgradeAckSuffix   = "-upgrade-ack"
	upgradeEventSuffix = "-upgrade-event"
)

var upgradeReceiptRetryInterval = 3 * time.Second

func upgradeAck(result upgrade.Outcome) *pb.RptAck {
	// A failed stop/start is retryable. Keep the alert visible without
	// committing a terminal ACK before the watchdog finishes recovery.
	if !result.Complete {
		return &pb.RptAck{CmdId: result.CommandID, Stage: pb.RptAck_RECEIVED, Message: result.Message}
	}
	ack := &pb.RptAck{CmdId: result.CommandID, Stage: pb.RptAck_FAILED, Code: 1, Message: result.Message}
	if result.Success {
		ack.Stage = pb.RptAck_DONE
		ack.Code = 0
	}
	return ack
}

func (c *Client) sendUpgradeResults(stream pb.AgentChannel_ChannelClient, generation uint64, seen map[string]string) error {
	results, err := upgrade.Outcomes(c.workDir)
	if err != nil {
		c.log.Error("read persistent upgrade results", "err", err)
		return nil
	}
	active := make(map[string]bool, len(results))
	for _, result := range results {
		active[result.ID] = true
	}
	for key := range seen {
		if !active[key] {
			delete(seen, key)
		}
	}
	now := time.Now()
	for _, result := range results {
		data, _ := json.Marshal(result)
		digest := sha256.Sum256(data)
		key := hex.EncodeToString(digest[:16])
		ackReportID := key + upgradeAckSuffix
		eventReportID := ""
		if !result.Success {
			eventReportID = key + upgradeEventSuffix
		}
		if prev, ok := seen[result.ID]; ok {
			prevDigest, prevMsStr, _ := strings.Cut(prev, "@")
			if prevDigest == key {
				ackDone := c.hasReportReceipt(ackReportID)
				eventDone := eventReportID == "" || c.hasReportReceipt(eventReportID)
				if ackDone && eventDone {
					continue
				}
				if prevMs, parseErr := strconv.ParseInt(prevMsStr, 10, 64); parseErr == nil &&
					now.UnixMilli()-prevMs < upgradeReceiptRetryInterval.Milliseconds() {
					continue
				}
			}
		}
		ack := upgradeAck(result)
		if !c.hasReportReceipt(ackReportID) {
			r := c.wrapAck(ack)
			r.ReportId = ackReportID
			// This path reads the durable upgrade ledger directly, bypassing
			// the normal offline queue that sets Reliable for queued reports.
			r.Reliable = true
			if err := c.sendReport(stream, r, generation); err != nil {
				return err
			}
		}
		if eventReportID != "" && !c.hasReportReceipt(eventReportID) {
			action := "alert_only"
			if result.RolledBack {
				action = "restored"
			}
			event := &pb.RptSecurityEvent{Type: "self_defense", RuleId: "agent-upgrade", RuleName: "Agent upgrade startup failure", Severity: pb.Severity_SEV_HIGH, Detail: string(data), ActionTaken: action, EventTs: result.Time.UnixMilli()}
			if err := c.sendReport(stream, &pb.Report{AgentId: c.state.AgentID, ReportId: eventReportID, Reliable: true, Ts: result.Time.UnixMilli(), Payload: &pb.Report_SecurityEvent{SecurityEvent: event}}, generation); err != nil {
				return err
			}
		}
		c.dedup.Put(result.CommandID, ack)
		seen[result.ID] = key + "@" + strconv.FormatInt(now.UnixMilli(), 10)
	}
	return nil
}
