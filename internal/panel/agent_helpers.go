package panel

import (
	"encoding/json"
	"log"
	"log/slog"

	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
)

// Псевдонимы ошибок хранилища, чтобы не тянуть store в каждый обработчик.
var (
	storeTokenUsed    = store.ErrTokenUsed
	storeTokenExpired = store.ErrTokenExpired
)

// storeHello преобразует приветствие агента в запись базы.
func storeHello(h protocol.Hello, resources json.RawMessage) store.NodeHello {
	return store.NodeHello{
		AgentVersion:    h.AgentVersion,
		ProtocolVersion: h.ProtocolVersion,
		OSName:          h.OS,
		Arch:            h.Arch,
		Kernel:          h.Kernel,
		DockerVersion:   h.DockerVersion,
		Resources:       resources,
	}
}

// storeMetric преобразует метрики протокола в запись базы.
func storeMetric(r protocol.Resources) store.NodeMetric {
	return store.NodeMetric{
		CPUPercent: r.CPUPercent,
		MemUsed:    r.MemUsed,
		MemTotal:   r.MemTotal,
		DiskUsed:   r.DiskUsed,
		DiskTotal:  r.DiskTotal,
		Load1:      r.Load1,
		Uptime:     r.Uptime,
	}
}

// newStdLogger перенаправляет журнал http.Server в slog.
func newStdLogger(l *slog.Logger) *log.Logger {
	return slog.NewLogLogger(l.Handler(), slog.LevelWarn)
}
