package guard

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateManualBlockIP(t *testing.T) {
	mgmt := []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10")}

	if got, err := ValidateManualBlockIP("203.0.113.5", mgmt); err != nil || got.String() != "203.0.113.5" {
		t.Fatalf("expected valid IPv4, got %v err=%v", got, err)
	}
	if got, err := ValidateManualBlockIP("2001:db8::99", mgmt); err != nil || got.String() != "2001:db8::99" {
		t.Fatalf("expected valid IPv6, got %v err=%v", got, err)
	}
	if got, err := ValidateManualBlockIP("::ffff:203.0.113.5", mgmt); err != nil || got.String() != "203.0.113.5" {
		t.Fatalf("expected unmapped IPv4-in-IPv6, got %v err=%v", got, err)
	}

	rejected := []string{
		"",
		"example.com",
		"203.0.113.0/24",
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"::",
		"169.254.1.1",
		"fe80::1",
		"224.0.0.1",
		"ff02::1",
		"255.255.255.255",
		"198.51.100.10",
		"2001:db8::10",
	}
	for _, raw := range rejected {
		if got, err := ValidateManualBlockIP(raw, mgmt); err == nil {
			t.Fatalf("expected %q to be rejected, got %v", raw, got)
		}
	}
}

func TestManualIPBlockerLifecycleAndFailures(t *testing.T) {
	var mu sync.Mutex
	active := map[netip.Addr]bool{}
	var failApply error

	blocker := NewManualIPBlockerWithApply(func(ip netip.Addr, enabled bool) error {
		mu.Lock()
		defer mu.Unlock()
		if failApply != nil {
			return failApply
		}
		if enabled {
			active[ip] = true
		} else {
			delete(active, ip)
		}
		return nil
	}, nil)
	defer blocker.Close()

	// Reject out-of-range duration
	if _, _, err := blocker.Block("203.0.113.9", 5*time.Second, nil); err == nil || !strings.Contains(err.Error(), "invalid_duration") {
		t.Fatalf("expected invalid_duration, got %v", err)
	}

	// Block succeeds and applies firewall rule
	ip, exp, err := blocker.Block("203.0.113.9", 60*time.Second, nil)
	if err != nil || ip.String() != "203.0.113.9" || exp.IsZero() {
		t.Fatalf("block failed: ip=%v exp=%v err=%v", ip, exp, err)
	}
	if !blocker.Has(ip) || blocker.ActiveCount() != 1 {
		t.Fatalf("expected active block count 1, got %d", blocker.ActiveCount())
	}

	// Firewall apply failure is surfaced without inserting state
	failApply = errors.New("iptables busy")
	if _, _, err := blocker.Block("203.0.113.10", 60*time.Second, nil); err == nil || !strings.Contains(err.Error(), "firewall_apply_failed") {
		t.Fatalf("expected firewall_apply_failed, got %v", err)
	}
	if blocker.ActiveCount() != 1 {
		t.Fatalf("failed block mutated active count: %d", blocker.ActiveCount())
	}
	failApply = nil

	// Unblock removes rule and is idempotent
	unblockedIP, existed, err := blocker.Unblock("203.0.113.9", nil)
	if err != nil || !existed || unblockedIP != ip {
		t.Fatalf("unblock failed: ip=%v existed=%v err=%v", unblockedIP, existed, err)
	}
	if blocker.Has(ip) || blocker.ActiveCount() != 0 {
		t.Fatalf("expected active block count 0 after unblock")
	}
	_, existed, err = blocker.Unblock("203.0.113.9", nil)
	if err != nil || existed {
		t.Fatalf("expected idempotent unblock with existed=false, got existed=%v err=%v", existed, err)
	}
}
