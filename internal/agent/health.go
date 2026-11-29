package agent

import (
	"context"
	"net"
	"time"
)

const (
	healthInterval = 10 * time.Second
	healthFails    = 3
)

// startHealth запускает проверку туннеля и переключение fail-режима.
func (a *Agent) startHealth(ctx context.Context, cfg *routingConf) {
	a.stopHealth()
	if cfg == nil || cfg.TTContainer == "" {
		return
	}
	hctx, cancel := context.WithCancel(ctx)

	a.healthMu.Lock()
	a.healthCancel = cancel
	a.healthMu.Unlock()

	go func() {
		failures := 0
		down := false
		ticker := time.NewTicker(healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-ticker.C:
				ok := a.tunnelHealthy(hctx, cfg)
				if ok {
					failures = 0
					if down {
						if err := a.setTunnelDown(hctx, false); err == nil {
							a.log.Info("туннель восстановлен, блокировка снята")
							a.sendEvent(hctx, "link.restored", "info",
								"Туннель восстановлен", cfg.TTContainer)
						}
						down = false
					}
					continue
				}
				failures++
				if failures >= healthFails && !down {
					if err := a.setTunnelDown(hctx, true); err == nil {
						a.log.Warn("туннель недоступен, включён fail-режим", "mode", cfg.FailMode)
						a.sendEvent(hctx, "link.down", "warning",
							"Туннель недоступен: "+cfg.FailMode, cfg.TTContainer)
					}
					down = true
				}
			}
		}
	}()
}

// stopHealth останавливает проверку.
func (a *Agent) stopHealth() {
	a.healthMu.Lock()
	cancel := a.healthCancel
	a.healthCancel = nil
	a.healthMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// tunnelHealthy проверяет контейнер клиента и доступность сервера.
func (a *Agent) tunnelHealthy(ctx context.Context, cfg *routingConf) bool {
	var inspect struct {
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
	}
	if err := a.dockerGet(ctx, "/containers/"+cfg.TTContainer+"/json", &inspect); err != nil {
		return false
	}
	if !inspect.State.Running {
		return false
	}
	if cfg.EndpointAddr == "" {
		return true
	}
	conn, err := net.DialTimeout("tcp", cfg.EndpointAddr, 3*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
