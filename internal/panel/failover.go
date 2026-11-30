package panel

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"vpnpanel/internal/store"
)

const (
	failoverInterval = 20 * time.Second
	// Сколько проверок подряд нужно, чтобы поверить в обрыв и в восстановление.
	failoverDownChecks = 3
	failoverUpChecks   = 3
	// Таймаут проверки выходного узла цепочки.
	failoverDialTimeout = 3 * time.Second
)

var errNoChainLink = errors.New("у цепочки нет звеньев")

// failoverMonitor переключает входной узел на резервную цепочку и обратно.
type failoverMonitor struct {
	mu   sync.Mutex
	down map[int64]int // неудачные проверки основной цепочки подряд
	up   map[int64]int // успешные проверки, пока узел на резерве
}

func newFailoverMonitor() *failoverMonitor {
	return &failoverMonitor{down: map[int64]int{}, up: map[int64]int{}}
}

// startFailover запускает фоновую проверку цепочек с резервом.
func (p *Panel) startFailover(ctx context.Context) {
	ticker := time.NewTicker(failoverInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.failoverOnce(ctx)
		}
	}
}

// failoverOnce проверяет все основные цепочки, у которых есть резерв.
func (p *Panel) failoverOnce(ctx context.Context) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return
	}
	for i := range chains {
		primary := &chains[i]
		if !primary.BackupChainID.Valid {
			continue
		}
		if !p.hub.online(primary.EntryNodeID) {
			continue
		}
		backup, err := p.st.Chain(ctx, primary.BackupChainID.Int64)
		if err != nil || backup.EntryNodeID != primary.EntryNodeID {
			continue
		}
		activeID, err := p.st.ActiveChain(ctx, primary.EntryNodeID)
		if err != nil {
			continue
		}
		healthy := p.chainHealthy(ctx, primary)

		p.fo.mu.Lock()
		if healthy {
			p.fo.down[primary.ID] = 0
			p.fo.up[primary.ID]++
		} else {
			p.fo.up[primary.ID] = 0
			p.fo.down[primary.ID]++
		}
		fails := p.fo.down[primary.ID]
		oks := p.fo.up[primary.ID]
		p.fo.mu.Unlock()

		switch {
		case !healthy && fails >= failoverDownChecks && activeID != backup.ID:
			p.switchChain(ctx, primary, backup, true, "выходной узел не отвечает")
		case healthy && oks >= failoverUpChecks && activeID == backup.ID:
			p.switchChain(ctx, backup, primary, false, "основной выход снова отвечает")
		}
	}
}

// chainHealthy проверяет, что выходной узел цепочки отвечает на своём порту.
func (p *Panel) chainHealthy(ctx context.Context, chain *store.Chain) bool {
	addr, err := p.chainEndpoint(ctx, chain)
	if err != nil {
		return false
	}
	dialer := net.Dialer{Timeout: failoverDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// chainEndpoint возвращает адрес выходного узла цепочки.
func (p *Panel) chainEndpoint(ctx context.Context, chain *store.Chain) (string, error) {
	for _, linkID := range chain.LinkIDs {
		link, err := p.st.Link(ctx, linkID)
		if err != nil {
			continue
		}
		exit, err := p.st.Node(ctx, link.ExitNodeID)
		if err != nil {
			continue
		}
		return net.JoinHostPort(exit.Address, strconv.Itoa(link.Port)), nil
	}
	return "", errNoChainLink
}

// switchChain переводит входной узел с одной цепочки на другую и применяет его.
func (p *Panel) switchChain(ctx context.Context, from, to *store.Chain, toBackup bool, reason string) {
	entry, err := p.st.Node(ctx, from.EntryNodeID)
	if err != nil {
		return
	}
	var link *store.Link
	for _, linkID := range to.LinkIDs {
		l, err := p.st.Link(ctx, linkID)
		if err != nil {
			continue
		}
		link = l
		break
	}
	if link == nil {
		return
	}
	exit, err := p.st.Node(ctx, link.ExitNodeID)
	if err != nil {
		return
	}

	if err := p.ensureTTClient(ctx, entry, exit, link.Port, link.Username, TTListenTUN); err != nil {
		p.log.Warn("не удалось переключить клиент TrustTunnel", "error", err)
		return
	}
	if toBackup {
		_ = p.st.SetActiveChain(ctx, entry.ID, to.ID, reason)
	} else {
		_ = p.st.ClearActiveChain(ctx, entry.ID)
	}
	if _, err := p.ApplyNode(ctx, entry.ID); err != nil {
		p.log.Warn("узел не применил переключение", "node", entry.ID, "error", err)
		return
	}

	p.fo.mu.Lock()
	p.fo.down[from.ID], p.fo.up[from.ID] = 0, 0
	p.fo.mu.Unlock()

	title := "Переключение на резервную цепочку: " + to.Name
	kind := "warning"
	if !toBackup {
		title = "Возврат на основную цепочку: " + to.Name
		kind = "info"
	}
	_ = p.st.AddEvent(ctx, "chain.failover", kind, title, reason)
	p.log.Info("переключение цепочки", "from", from.Name, "to", to.Name, "reason", reason)
}
