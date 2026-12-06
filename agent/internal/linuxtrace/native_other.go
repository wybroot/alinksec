//go:build !linux

package linuxtrace

import "fmt"

type unsupported struct{}

func newNative(*Monitor, string) native { return unsupported{} }
func (unsupported) start() error        { return fmt.Errorf("native capture requires Linux") }
func (unsupported) check() error        { return fmt.Errorf("native capture requires Linux") }
func (unsupported) close() error        { return nil }

func VerifyLiveIdentity(Identity) (string, error) {
	return "", fmt.Errorf("native verification requires Linux")
}

func Terminate(Identity) error {
	return fmt.Errorf("native termination requires Linux")
}

func canonicalPath(p string) (string, error) {
	return p, nil
}
