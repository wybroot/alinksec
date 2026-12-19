//go:build !linux && !windows

package guard

import (
	"fmt"
	"net/netip"
)

func applyManualIPBlockPlatform(netip.Addr, bool) error {
	return fmt.Errorf("manual IP blocking is not supported on this operating system")
}

func ClearManualIPBlockFirewall() error {
	return nil
}
