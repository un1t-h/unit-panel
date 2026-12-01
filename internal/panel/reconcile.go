package panel

import (
	"context"
	"time"
)

// startReconcile один раз после старта применяет желаемое состояние ко всем
// подключённым узлам. Это нужно после обновления панели/миграции схемы:
// агент мог сохранить документ старого формата (например, одиночный tt-client).
func (p *Panel) startReconcile(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
	}
	nodes, err := p.st.Nodes(ctx)
	if err != nil {
		p.log.Warn("реконсиляция: не удалось прочитать узлы", "error", err)
		return
	}
	for _, n := range nodes {
		if n.ID == 0 || !p.hub.online(n.ID) {
			continue
		}
		if _, err := p.ApplyNode(ctx, n.ID); err != nil {
			p.log.Warn("реконсиляция узла не удалась", "node", n.ID, "error", err)
			continue
		}
		p.log.Info("узел реконсилирован после старта", "node", n.ID)
	}
}
