package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
)

// Сроки хранения (ТЗ §12): минуты — 7 дней, часы — 90 дней, сутки — бессрочно.
const (
	minuteRetention = 7 * 24 * time.Hour
	hourRetention   = 90 * 24 * time.Hour
	// client_stat нужен для последних двух срезов профиля (скорость и статус);
	// старые строки удаляем, иначе таблица растёт каждые 15 секунд.
	clientStatRetention = 48 * time.Hour
)

// counterCache хранит последние абсолютные значения счётчиков, чтобы считать дельты
// и корректно переживать сброс счётчиков и перезапуск контейнеров (ТЗ §12).
type counterCache struct {
	mu   sync.Mutex
	data map[string]store.LastCounter
}

func newCounterCache() *counterCache {
	return &counterCache{data: map[string]store.LastCounter{}}
}

func counterKey(scope string, refID int64) string {
	return scope + ":" + strconv.FormatInt(refID, 10)
}

// recordDelta сохраняет приращение трафика в минутный интервал.
func (p *Panel) recordDelta(ctx context.Context, scope string, refID, rx, tx int64) {
	key := counterKey(scope, refID)
	p.counters.mu.Lock()
	last, known := p.counters.data[key]
	p.counters.mu.Unlock()

	if !known {
		// Первый замер после старта: берём сохранённое значение из базы.
		if stored, err := p.st.Counters(ctx, scope); err == nil {
			if v, ok := stored[refID]; ok {
				last, known = v, true
			}
		}
	}

	var dRx, dTx int64
	if known {
		dRx = rx - last.Rx
		dTx = tx - last.Tx
		// Счётчик сбросился (перезапуск интерфейса/контейнера): дельта = новое значение.
		if dRx < 0 {
			dRx = rx
		}
		if dTx < 0 {
			dTx = tx
		}
	}

	p.counters.mu.Lock()
	p.counters.data[key] = store.LastCounter{Rx: rx, Tx: tx}
	p.counters.mu.Unlock()

	if dRx == 0 && dTx == 0 {
		return
	}
	bucket := store.TruncateBucket(time.Now(), store.StepMinute)
	if err := p.st.AddTraffic(ctx, store.StepMinute, scope, refID, bucket, dRx, dTx); err != nil {
		p.log.Debug("не удалось сохранить трафик", "scope", scope, "ref", refID, "error", err)
	}
	if err := p.st.SaveCounter(ctx, scope, refID, rx, tx); err != nil {
		p.log.Debug("не удалось сохранить счётчик", "scope", scope, "ref", refID, "error", err)
	}
}

// statsRollup сворачивает минутные данные в часы и сутки и чистит старое.
func (p *Panel) statsRollup(ctx context.Context) {
	now := time.Now()
	from := now.Add(-3 * time.Hour).Unix()
	to := now.Unix()
	if err := p.st.RollupTraffic(ctx, from, to); err != nil {
		p.log.Warn("свёртка трафика", "error", err)
	}
	if err := p.st.PruneTraffic(ctx,
		now.Add(-minuteRetention).Unix(),
		now.Add(-hourRetention).Unix()); err != nil {
		p.log.Warn("очистка трафика", "error", err)
	}
	if err := p.st.PruneClientStats(ctx, now.Add(-clientStatRetention).Unix()); err != nil {
		p.log.Warn("очистка срезов client_stat", "error", err)
	}
}

// statsBackfill один раз пересчитывает часы/сутки за последние 7 дней
// (столько хранятся минуты). Нужен после исправления rollup: старые часовые
// корзины были затёрты частичными окнами и сами не восстановятся.
func (p *Panel) statsBackfill(ctx context.Context) {
	if v, ok, _ := p.st.Setting(ctx, "stats.rollup_v2"); ok && v == "done" {
		return
	}
	now := time.Now()
	if err := p.st.RollupTraffic(ctx, now.Add(-minuteRetention).Unix(), now.Unix()); err != nil {
		p.log.Warn("не удалось пересчитать старую статистику", "error", err)
		return
	}
	_ = p.st.SetSetting(ctx, "stats.rollup_v2", "done")
	_ = p.st.SetSetting(ctx, "stats.rollup_v2_at", now.UTC().Format(time.RFC3339))
	p.log.Info("старая статистика пересчитана", "since", now.Add(-minuteRetention).UTC().Format(time.RFC3339))
}

// statsLoop2 собирает статус/скорость клиентов каждые 15 секунд и
// сворачивает трафик раз в 10 минут.
func (p *Panel) statsLoop2(ctx context.Context) {
	p.statsBackfill(ctx)
	collect := time.NewTicker(15 * time.Second)
	rollup := time.NewTicker(10 * time.Minute)
	defer collect.Stop()
	defer rollup.Stop()
	p.collectAWGStats(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-collect.C:
			p.collectAWGStats(ctx)
		case <-rollup.C:
			p.statsRollup(ctx)
		}
	}
}

// statsPeriod определяет шаг агрегации по длительности периода.
func statsPeriod(from, to int64) string {
	span := to - from
	switch {
	case span <= 48*3600:
		return store.StepMinute
	case span <= 45*24*3600:
		return store.StepHour
	default:
		return store.StepDay
	}
}

// handleStatsSeries отдаёт ряды трафика по клиентам или узлам.
func (p *Panel) handleStatsSeries(w http.ResponseWriter, r *http.Request) {
	from, to := statsRange(r)
	step := r.URL.Query().Get("step")
	if step == "" {
		step = statsPeriod(from, to)
	}
	scope := r.URL.Query().Get("scope")
	if scope != store.ScopeNode {
		scope = store.ScopeClient
	}

	ids := p.statsIDs(r, scope)
	series, err := p.st.TrafficSeries(r.Context(), step, scope, ids, from, to)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать статистику")
		return
	}
	out := make([]map[string]any, 0, len(series))
	for refID, points := range series {
		list := make([][3]int64, 0, len(points))
		for _, pt := range points {
			list = append(list, [3]int64{pt.Bucket, pt.RxBytes, pt.TxBytes})
		}
		out = append(out, map[string]any{"ref_id": refID, "points": list})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"step":   step,
		"from":   from,
		"to":     to,
		"series": out,
	})
}

// handleStatsTop — топ клиентов или узлов по трафику, плюс общий итог.
func (p *Panel) handleStatsTop(w http.ResponseWriter, r *http.Request) {
	from, to := statsRange(r)
	step := statsPeriod(from, to)
	scope := r.URL.Query().Get("scope")
	if scope != store.ScopeNode {
		scope = store.ScopeClient
	}
	limit := queryInt(r, "limit", 10)
	points, ids, err := p.st.TopTraffic(r.Context(), step, scope, from, to, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать статистику")
		return
	}
	out := make([]map[string]any, 0, len(points))
	for i, pnt := range points {
		out = append(out, map[string]any{
			"ref_id":   ids[i],
			"name":     p.statsName(r.Context(), scope, ids[i]),
			"rx_bytes": pnt.RxBytes,
			"tx_bytes": pnt.TxBytes,
		})
	}
	// total_rx/total_tx — это весь трафик области, а не сумма top-N.
	totalRx, totalTx, err := p.st.TrafficTotals(r.Context(), step, scope, from, to)
	if err != nil {
		p.log.Warn("не удалось посчитать общий трафик", "error", err)
		for _, pnt := range points {
			totalRx += pnt.RxBytes
			totalTx += pnt.TxBytes
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"step":     step,
		"top":      out,
		"total_rx": totalRx,
		"total_tx": totalTx,
	})
}

// handleStatsStatus — текущее состояние подключений и счётчики за сутки.
func (p *Panel) handleStatsStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	clients, err := p.st.Clients(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать клиентов")
		return
	}
	from := store.TruncateBucket(time.Now().Add(-24*time.Hour), store.StepHour)
	to := time.Now().Unix()
	out := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		profiles, _ := p.st.ProfilesByClient(ctx, c.ID)
		for _, prof := range profiles {
			rx, tx, _ := p.st.TrafficTotal(ctx, store.StepHour, store.ScopeClient, prof.ID, from, to)
			if rx == 0 && tx == 0 {
				// Часовой свёртки ещё нет — считаем по минутам.
				rx, tx, _ = p.st.TrafficTotal(ctx, store.StepMinute, store.ScopeClient, prof.ID, from, to)
			}
			stats, _ := p.st.LatestClientStats(ctx, prof.NodeID)
			st := stats[prof.ID]
			online := st.HandshakeAt > 0 && time.Since(time.Unix(st.HandshakeAt, 0)) < 3*time.Minute
			out = append(out, map[string]any{
				"client_id":      c.ID,
				"client":         c.Name,
				"profile_id":     prof.ID,
				"address":        prof.Address,
				"node_id":        prof.NodeID,
				"online":         online,
				"last_handshake": unixToRFC(st.HandshakeAt),
				"rx_bytes_24h":   rx,
				"tx_bytes_24h":   tx,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func statsRange(r *http.Request) (int64, int64) {
	now := time.Now()
	to := now.Unix()
	from := now.Add(-24 * time.Hour).Unix()
	if v := r.URL.Query().Get("from"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			from = n
		}
	}
	if v := r.URL.Query().Get("to"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			to = n
		}
	}
	if from >= to {
		from = to - 3600
	}
	return from, to
}

func (p *Panel) statsIDs(r *http.Request, scope string) []int64 {
	raw := strings.TrimSpace(r.URL.Query().Get("ids"))
	if raw == "" {
		return nil
	}
	var ids []int64
	for _, part := range strings.Split(raw, ",") {
		if n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
			ids = append(ids, n)
		}
	}
	return ids
}

func (p *Panel) statsName(ctx context.Context, scope string, refID int64) string {
	if scope == store.ScopeNode {
		if node, err := p.st.Node(ctx, refID); err == nil {
			return node.Name
		}
		return "узел " + strconv.FormatInt(refID, 10)
	}
	prof, err := p.st.Profile(ctx, refID)
	if err != nil {
		return "профиль " + strconv.FormatInt(refID, 10)
	}
	client, err := p.st.Client(ctx, prof.ClientID)
	if err != nil {
		return prof.Address
	}
	return client.Name + " · " + prof.Address
}

// recordNodeTraffic сохраняет дельту сетевых счётчиков узла из heartbeat.
func (p *Panel) recordNodeTraffic(ctx context.Context, nodeID int64, res protocol.Resources) {
	if res.RxBytes == 0 && res.TxBytes == 0 {
		return
	}
	p.recordDelta(ctx, store.ScopeNode, nodeID, res.RxBytes, res.TxBytes)
}

// seriesJSON используется только в отладочных сценариях.
func seriesJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
