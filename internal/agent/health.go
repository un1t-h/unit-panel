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

// startHealth запускает проверку каждого выхода и fail-политику по меткам.
func (a *Agent) startHealth(ctx context.Context, cfg *routingConf) {
	a.stopHealth()
	if cfg == nil || len(cfg.Exits) == 0 {
		return
	}
	hctx, cancel := context.WithCancel(ctx)

	a.healthMu.Lock()
	a.healthCancel = cancel
	a.healthMu.Unlock()

	go func() {
		failures := map[int64]int{}
		down := map[int64]bool{}

		check := func() {
			changed := false
			for _, e := range cfg.Exits {
				healthy := a.exitHealthy(hctx, e)
				if healthy {
					failures[e.LinkID] = 0
					if down[e.LinkID] {
						delete(down, e.LinkID)
						changed = true
						a.log.Info("выход восстановлен", "link", e.LinkID, "container", e.Container)
						a.sendEvent(hctx, "link.restored", "info",
							"Выход восстановлен", e.Container)
					}
					continue
				}
				failures[e.LinkID]++
				if failures[e.LinkID] >= healthFails && !down[e.LinkID] {
					down[e.LinkID] = true
					changed = true
					a.log.Warn("выход недоступен, включена fail-политика",
						"link", e.LinkID, "container", e.Container, "mode", cfg.FailMode)
					a.sendEvent(hctx, "link.down", "warning",
						"Выход недоступен: "+cfg.FailMode, e.Container)
				}
			}
			if !changed {
				return
			}
			if err := a.setExitPolicy(hctx, cfg, down); err != nil {
				a.log.Warn("не удалось применить fail-политику", "error", err)
			}
		}

		// Первая проверка сразу: после apply не ждём полного интервала.
		check()
		ticker := time.NewTicker(healthInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hctx.Done():
				return
			case <-ticker.C:
				check()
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

// exitHealthy проверяет контейнер клиента и доступность endpoint.
func (a *Agent) exitHealthy(ctx context.Context, e exitConf) bool {
	if e.Container != "" {
		var inspect struct {
			State struct {
				Running bool `json:"Running"`
			} `json:"State"`
		}
		if err := a.dockerGet(ctx, "/containers/"+e.Container+"/json", &inspect); err != nil {
			return false
		}
		if !inspect.State.Running {
			return false
		}
	}
	if e.EndpointAddr == "" {
		return true
	}
	conn, err := net.DialTimeout("tcp", e.EndpointAddr, 3*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
