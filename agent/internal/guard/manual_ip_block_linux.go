//go:build linux

package guard

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
)

const manualBlockChain = "ALINKSEC_MANUAL_BLOCK"

func applyManualIPBlockPlatform(ip netip.Addr, enabled bool) error {
	ip = ip.Unmap()
	ipv6 := ip.Is6()
	if enabled {
		if err := runLoginFirewall(ipv6, "-S", manualBlockChain); err != nil {
			if !missingLoginRule(err) {
				return err
			}
			if err := runLoginFirewall(ipv6, "-N", manualBlockChain); err != nil {
				return err
			}
		}
		if err := runLoginFirewall(ipv6, "-C", "INPUT", "-j", manualBlockChain); err != nil {
			if !missingLoginRule(err) {
				return err
			}
			if err := runLoginFirewall(ipv6, "-I", "INPUT", "1", "-j", manualBlockChain); err != nil {
				return err
			}
		}
	} else {
		if err := runLoginFirewall(ipv6, "-S", manualBlockChain); err != nil {
			if missingLoginRule(err) {
				return nil
			}
			return err
		}
	}

	comment := fmt.Sprintf("alinksec-manual-ip:%x", sha256.Sum256([]byte(ip.String())))[:31]
	rule := []string{manualBlockChain, "-s", ip.String(), "-m", "comment", "--comment", comment, "-j", "DROP"}
	checkErr := runLoginFirewall(ipv6, append([]string{"-C"}, rule...)...)
	if checkErr != nil && !missingLoginRule(checkErr) {
		return checkErr
	}
	exists := checkErr == nil
	if enabled && !exists {
		return runLoginFirewall(ipv6, append([]string{"-A"}, rule...)...)
	}
	if !enabled && exists {
		return runLoginFirewall(ipv6, append([]string{"-D"}, rule...)...)
	}
	return nil
}

// ClearManualIPBlockFirewall removes only the Agent-owned manual block chain during uninstall.
func ClearManualIPBlockFirewall() error {
	for _, ipv6 := range []bool{false, true} {
		if err := runLoginFirewall(ipv6, "-S", manualBlockChain); err != nil {
			if missingLoginRule(err) || errors.Is(err, exec.ErrNotFound) {
				continue
			}
			return err
		}
		if err := runLoginFirewall(ipv6, "-D", "INPUT", "-j", manualBlockChain); err != nil && !missingLoginRule(err) {
			return err
		}
		if err := runLoginFirewall(ipv6, "-F", manualBlockChain); err != nil {
			return err
		}
		if err := runLoginFirewall(ipv6, "-X", manualBlockChain); err != nil {
			return err
		}
	}
	return nil
}
