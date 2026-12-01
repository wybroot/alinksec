//go:build !linux && !(windows && amd64)

package proctrace

import "context"

type otherNative struct{}

func newNative(_ string) nativeRunner { return &otherNative{} }

func (*otherNative) run(ctx context.Context, m *Monitor) {
	m.setState("polling_only", "fallback_polling", "unsupported_platform")
	<-ctx.Done()
}
