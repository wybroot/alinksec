package guard

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	MinManualBlockDuration     = 60 * time.Second
	MaxManualBlockDuration     = 24 * time.Hour
	DefaultManualBlockDuration = 30 * time.Minute
	MaxActiveManualBlocks      = 1024
)

type manualBlockEntry struct {
	ip      netip.Addr
	expires time.Time
	timer   *time.Timer
}

// ManualIPBlocker enforces bounded, operator-initiated IPv4/IPv6 source blocks
// using an Agent-owned firewall chain (Linux) or dynamic WFP sessions (Windows).
type ManualIPBlocker struct {
	mu      sync.Mutex
	entries map[netip.Addr]*manualBlockEntry
	applyFn func(ip netip.Addr, enabled bool) error
	nowFn   func() time.Time
}

func NewManualIPBlocker() *ManualIPBlocker {
	return &ManualIPBlocker{
		entries: map[netip.Addr]*manualBlockEntry{},
		applyFn: applyManualIPBlockPlatform,
		nowFn:   time.Now,
	}
}

// NewManualIPBlockerWithApply creates a blocker with a custom platform hook (used in unit tests).
func NewManualIPBlockerWithApply(applyFn func(ip netip.Addr, enabled bool) error, nowFn func() time.Time) *ManualIPBlocker {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ManualIPBlocker{
		entries: map[netip.Addr]*manualBlockEntry{},
		applyFn: applyFn,
		nowFn:   nowFn,
	}
}

// ValidateManualBlockIP validates a single literal IPv4/IPv6 address and rejects
// loopback, unspecified, multicast, link-local, broadcast, and management-server IPs.
func ValidateManualBlockIP(raw string, protectedIPs []netip.Addr) (netip.Addr, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 64 || strings.ContainsAny(trimmed, "/% \t\r\n") {
		return netip.Addr{}, fmt.Errorf("invalid_ip: target must be a single literal IPv4 or IPv6 address")
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid_ip: %s", trimmed)
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return netip.Addr{}, fmt.Errorf("protected_ip_refused: refusing to block loopback/unspecified/link-local/multicast IP %s", ip)
	}
	if ip.Is4() && ip.As4() == [4]byte{255, 255, 255, 255} {
		return netip.Addr{}, fmt.Errorf("protected_ip_refused: refusing to block broadcast IP %s", ip)
	}
	for _, protected := range protectedIPs {
		if protected.IsValid() && protected.Unmap() == ip {
			return netip.Addr{}, fmt.Errorf("protected_management_ip_refused: refusing to block management server IP %s", ip)
		}
	}
	return ip, nil
}

func (b *ManualIPBlocker) Block(raw string, duration time.Duration, protectedIPs []netip.Addr) (netip.Addr, time.Time, error) {
	ip, err := ValidateManualBlockIP(raw, protectedIPs)
	if err != nil {
		return netip.Addr{}, time.Time{}, err
	}
	if duration < MinManualBlockDuration || duration > MaxManualBlockDuration {
		return netip.Addr{}, time.Time{}, fmt.Errorf("invalid_duration: duration must be between %ds and %ds",
			int(MinManualBlockDuration.Seconds()), int(MaxManualBlockDuration.Seconds()))
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries == nil {
		b.entries = map[netip.Addr]*manualBlockEntry{}
	}
	existing, exists := b.entries[ip]
	if !exists && len(b.entries) >= MaxActiveManualBlocks {
		return netip.Addr{}, time.Time{}, fmt.Errorf("manual_block_capacity_exceeded: maximum %d active blocks", MaxActiveManualBlocks)
	}
	if err := b.applyFn(ip, true); err != nil {
		return netip.Addr{}, time.Time{}, fmt.Errorf("firewall_apply_failed: %w", err)
	}
	if existing != nil && existing.timer != nil {
		existing.timer.Stop()
	}
	expires := b.nowFn().Add(duration)
	entry := &manualBlockEntry{ip: ip, expires: expires}
	entry.timer = time.AfterFunc(duration, func() {
		b.expire(ip, entry)
	})
	b.entries[ip] = entry
	return ip, expires, nil
}

func (b *ManualIPBlocker) Unblock(raw string, protectedIPs []netip.Addr) (netip.Addr, bool, error) {
	ip, err := ValidateManualBlockIP(raw, protectedIPs)
	if err != nil {
		return netip.Addr{}, false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	existing, existed := b.entries[ip]
	if existing != nil && existing.timer != nil {
		existing.timer.Stop()
	}
	if err := b.applyFn(ip, false); err != nil {
		return ip, existed, fmt.Errorf("firewall_remove_failed: %w", err)
	}
	delete(b.entries, ip)
	return ip, existed, nil
}

func (b *ManualIPBlocker) expire(ip netip.Addr, expected *manualBlockEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.entries[ip] != expected {
		return
	}
	_ = b.applyFn(ip, false)
	delete(b.entries, ip)
}

func (b *ManualIPBlocker) Has(ip netip.Addr) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.entries[ip.Unmap()]
	return ok
}

func (b *ManualIPBlocker) ActiveCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

func (b *ManualIPBlocker) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var firstErr error
	for ip, entry := range b.entries {
		if entry != nil && entry.timer != nil {
			entry.timer.Stop()
		}
		if err := b.applyFn(ip, false); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(b.entries, ip)
	}
	return firstErr
}
