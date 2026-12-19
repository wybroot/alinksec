//go:build windows

package guard

import (
	"net/netip"
	"sync"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var (
	winManualBlockMu       sync.Mutex
	winManualBlockSessions = map[netip.Addr]*wf.Session{}
)

func applyManualIPBlockPlatform(ip netip.Addr, enabled bool) error {
	ip = ip.Unmap()
	winManualBlockMu.Lock()
	defer winManualBlockMu.Unlock()

	if !enabled {
		s := winManualBlockSessions[ip]
		if s == nil {
			return nil
		}
		delete(winManualBlockSessions, ip)
		return s.Close()
	}
	if winManualBlockSessions[ip] != nil {
		return nil
	}

	s, err := wf.New(&wf.Options{
		Name:                    "ALinkSec Manual IP Block",
		Description:             "Operator-initiated bounded remote IP block",
		Dynamic:                 true,
		TransactionStartTimeout: time.Second,
	})
	if err != nil {
		return err
	}
	cleanup := func(cause error) error {
		_ = s.Close()
		return cause
	}
	subGUID, err := windows.GenerateGUID()
	if err != nil {
		return cleanup(err)
	}
	sub := wf.SublayerID(subGUID)
	if err = s.AddSublayer(&wf.Sublayer{ID: sub, Name: "ALinkSec Manual IP Block", Weight: 65533}); err != nil {
		return cleanup(err)
	}
	layer := wf.LayerALEAuthRecvAcceptV6
	if ip.Is4() {
		layer = wf.LayerALEAuthRecvAcceptV4
	}
	ruleGUID, err := windows.GenerateGUID()
	if err != nil {
		return cleanup(err)
	}
	if err = s.AddRule(&wf.Rule{
		ID:         wf.RuleID(ruleGUID),
		Name:       "ALinkSec Manual IP Block",
		Layer:      layer,
		Sublayer:   sub,
		Weight:     1,
		Action:     wf.ActionBlock,
		HardAction: true,
		Conditions: []*wf.Match{
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: ip},
		},
	}); err != nil {
		return cleanup(err)
	}
	winManualBlockSessions[ip] = s
	return nil
}

// ClearManualIPBlockFirewall closes all active dynamic WFP manual-block sessions.
func ClearManualIPBlockFirewall() error {
	winManualBlockMu.Lock()
	defer winManualBlockMu.Unlock()
	var firstErr error
	for ip, s := range winManualBlockSessions {
		delete(winManualBlockSessions, ip)
		if err := s.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
