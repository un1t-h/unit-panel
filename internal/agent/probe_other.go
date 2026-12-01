//go:build !linux

package agent

import (
	"context"
	"errors"

	"vpnpanel/internal/protocol"
)

// probeExit на не-Linux платформах недоступен (SO_MARK — Linux-only).
func (a *Agent) probeExit(ctx context.Context, args protocol.ExitProbeArgs) protocol.Result {
	return protocol.Result{Error: errors.New("проверка выхода поддерживается только на Linux").Error()}
}
