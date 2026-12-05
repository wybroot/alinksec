package identity

import (
	"regexp"
	"testing"
)

func TestNonceFormatAndUniqueness(t *testing.T) {
	pattern := regexp.MustCompile(`^[A-Za-z0-9_.:-]{4,128}$`)
	seen := make(map[string]struct{}, 64)
	for i := 0; i < 64; i++ {
		n := Nonce()
		if len(n) < 32 {
			t.Fatalf("expected nonce length >= 32, got %d (%q)", len(n), n)
		}
		if !pattern.MatchString(n) {
			t.Fatalf("nonce %q does not match expected character set", n)
		}
		if _, dup := seen[n]; dup {
			t.Fatalf("duplicate nonce generated: %q", n)
		}
		seen[n] = struct{}{}
	}
}
