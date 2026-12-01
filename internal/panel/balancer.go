package panel

import (
	"context"
	"encoding/json"
	"math"
	"time"

	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
)

const (
	balanceInterval = 60 * time.Second
	// Полная проверка скорости идёт реже, чем проверка доступности:
	// 512 КБ на выход раз в 5 минут вместо 1 МБ каждую минуту.
	fullProbeInterval = 5 * time.Minute
	fullProbeURL      = "https://speed.cloudflare.com/__down?bytes=524288"
	exitHealthTTL     = 15 * time.Minute
	// Минимум, ниже которого измеренная скорость считается шумом.
	minExitKbps = 2000.0
)

// startBalancer периодически проверяет выходы и распределяет клиентов.
func (p *Panel) startBalancer(ctx context.Context) {
	go func() {
		p.probeExitsOnce(ctx, true)
		p.balanceOnce(ctx)
		ticker := time.NewTicker(balanceInterval)
		defer ticker.Stop()
		lastFull := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				full := time.Since(lastFull) >= fullProbeInterval
				if full {
					lastFull = time.Now()
				}
				p.probeExitsOnce(ctx, full)
				p.balanceOnce(ctx)
			}
		}
	}()
}

// probeExitsOnce измеряет доступность (и при full — скорость) выходов.
func (p *Panel) probeExitsOnce(ctx context.Context, full bool) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return
	}
	seen := map[int64]bool{}
	for i := range chains {
		chain := &chains[i]
		if p.activeChainFor(ctx, chain.EntryNodeID, chains) != chain {
			continue
		}
		if !p.hub.online(chain.EntryNodeID) {
			continue
		}
		for _, linkID := range chain.LinkIDs {
			if seen[linkID] {
				continue
			}
			seen[linkID] = true
			link, err := p.st.Link(ctx, linkID)
			if err != nil {
				continue
			}
			p.probeExit(ctx, chain.EntryNodeID, link, full)
		}
	}
	if full {
		_ = p.st.PurgeExitSamples(ctx, time.Now().Add(-7*24*time.Hour).Unix())
	}
}

func (p *Panel) probeExit(ctx context.Context, entryID int64, link *store.Link, full bool) {
	// При быстрой проверке сохраняем последнюю измеренную скорость.
	var previous *store.ExitHealth
	if !full {
		if h, err := p.st.ExitHealth(ctx, link.ID); err == nil {
			previous = h
		}
	}
	health := store.ExitHealth{LinkID: link.ID}
	if previous != nil {
		health.DownloadKbps = previous.DownloadKbps
		health.UploadKbps = previous.UploadKbps
	}
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := protocol.ExitProbeArgs{
		Mark:       exitMark(link.ID),
		TimeoutSec: 20,
		RTTOnly:    !full,
	}
	if full {
		args.URL = fullProbeURL
	}
	res, err := p.hub.call(probeCtx, entryID, protocol.CmdExitProbe, args, 30*time.Second)
	var data protocol.ExitProbeData
	if len(res.Data) > 0 {
		_ = json.Unmarshal(res.Data, &data)
	}
	health.RTTMs = data.RTTMs
	if full && data.DownloadKbps > 0 {
		health.DownloadKbps = data.DownloadKbps
	}
	if err != nil {
		health.Error = err.Error()
	} else if data.Error != "" {
		health.Error = data.Error
	}
	// Быстрая проверка не снимает ошибку полной проверки: выход возвращается
	// в балансировку только после успешного измерения скорости.
	if !full && previous != nil && previous.Error != "" && health.Error == "" {
		health.Error = previous.Error
	}
	if exitNode, err := p.st.Node(ctx, link.ExitNodeID); err == nil {
		if m, err := p.st.LatestNodeMetric(ctx, exitNode.ID); err == nil {
			health.CPUPercent = m.CPUPercent
			health.Load1 = m.Load1
		}
	}
	health.CheckedAt = time.Now().Unix()
	if err := p.st.UpsertExitHealth(ctx, health); err != nil {
		p.log.Debug("не удалось сохранить health выхода", "link", link.ID, "error", err)
	}
	// Успешный probe подтверждает, что звено работает: снимаем устаревший
	// failed, оставшийся после неудачного первичного применения.
	if health.Error == "" && link.State != store.LinkActive {
		_ = p.st.SetLinkState(ctx, link.ID, store.LinkActive)
	}
	if err := p.st.AddExitSample(ctx, store.ExitSample{
		LinkID: link.ID, At: health.CheckedAt, RTTMs: health.RTTMs,
		DownloadKbps: health.DownloadKbps, CPUPercent: health.CPUPercent, Load1: health.Load1,
	}); err != nil {
		p.log.Debug("не удалось сохранить sample выхода", "link", link.ID, "error", err)
	}
}

// exitCapacity оценивает пропускную способность выхода по измеренной скорости,
// весу звена и текущей загрузке exit-узла.
func exitCapacity(weight int, h *store.ExitHealth) float64 {
	if weight <= 0 {
		weight = 1
	}
	if h == nil || h.CheckedAt == 0 {
		// До первой проверки не отбрасываем выход: пусть получит клиентов,
		// а проба быстро покажет реальность.
		return float64(weight) * 10000
	}
	if h.Error != "" || time.Since(time.Unix(h.CheckedAt, 0)) > exitHealthTTL {
		return 0
	}
	kbps := float64(h.DownloadKbps)
	if kbps < minExitKbps {
		kbps = minExitKbps
	}
	// Загрузка exit-узла: CPU и load1 снижают эффективную ёмкость.
	factor := 1.0
	if h.CPUPercent > 60 {
		factor *= math.Max(0.3, 1-(h.CPUPercent-60)/100)
	}
	if h.Load1 > 1 {
		factor *= 1 / (1 + h.Load1/4)
	}
	return float64(weight) * kbps * factor
}

type exitCandidate struct {
	link     store.Link
	weight   int
	capacity float64
}

func (p *Panel) exitCandidates(ctx context.Context, chain *store.Chain) []exitCandidate {
	healths, _ := p.st.ExitHealthAll(ctx)
	byLink := map[int64]store.ExitHealth{}
	for _, h := range healths {
		byLink[h.LinkID] = h
	}
	weights := map[int64]int{}
	for _, cl := range chain.Links {
		weights[cl.LinkID] = cl.Weight
	}
	out := make([]exitCandidate, 0, len(chain.LinkIDs))
	for _, id := range chain.LinkIDs {
		link, err := p.st.Link(ctx, id)
		if err != nil {
			continue
		}
		h, ok := byLink[id]
		var hp *store.ExitHealth
		if ok {
			hp = &h
		}
		out = append(out, exitCandidate{
			link:     *link,
			weight:   weights[id],
			capacity: exitCapacity(weights[id], hp),
		})
	}
	return out
}

// pickExit выбирает наименее загруженный выход с учётом ёмкости.
func pickExit(cands []exitCandidate, counts map[int64]int) *exitCandidate {
	var best *exitCandidate
	bestScore := math.MaxFloat64
	for i := range cands {
		c := &cands[i]
		if c.capacity <= 0 {
			continue
		}
		score := float64(counts[c.link.ID]+1) / c.capacity
		if score < bestScore {
			bestScore = score
			best = c
		}
	}
	return best
}

// balanceOnce пересчитывает закрепления клиентов для цепочек с балансировкой.
func (p *Panel) balanceOnce(ctx context.Context) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return
	}
	for i := range chains {
		chain := &chains[i]
		if !chain.Balance || len(chain.LinkIDs) < 2 {
			continue
		}
		if p.activeChainFor(ctx, chain.EntryNodeID, chains) != chain {
			continue
		}
		if !p.hub.online(chain.EntryNodeID) {
			continue
		}
		if p.balanceChain(ctx, chain) {
			p.reapplyEntryNodeAsync(chain.EntryNodeID, "balance")
		}
	}
}

func (p *Panel) balanceChain(ctx context.Context, chain *store.Chain) bool {
	cands := p.exitCandidates(ctx, chain)
	healthy := make([]exitCandidate, 0, len(cands))
	for _, c := range cands {
		if c.capacity > 0 {
			healthy = append(healthy, c)
		}
	}
	if len(healthy) == 0 {
		return false
	}

	profiles, err := p.st.ActiveProfilesByNodeEnabled(ctx, chain.EntryNodeID)
	if err != nil {
		return false
	}
	assignments, err := p.st.ClientExits(ctx)
	if err != nil {
		return false
	}
	active := make(map[int64]bool, len(profiles))
	for _, prof := range profiles {
		active[prof.ID] = true
	}
	byProfile := map[int64]store.ClientExit{}
	counts := map[int64]int{}
	for _, a := range assignments {
		if !active[a.ProfileID] {
			continue
		}
		byProfile[a.ProfileID] = a
		counts[a.LinkID]++
	}

	changed := false

	// 1. Новые клиенты и клиенты упавших выходов.
	for _, prof := range profiles {
		a, ok := byProfile[prof.ID]
		if ok && a.Manual {
			continue
		}
		linkOK := false
		for _, c := range healthy {
			if ok && a.LinkID == c.link.ID {
				linkOK = true
				break
			}
		}
		if ok && linkOK {
			continue
		}
		if ok {
			counts[a.LinkID]--
		}
		best := pickExit(healthy, counts)
		if best == nil {
			continue
		}
		reason := "balance: новый клиент"
		if ok {
			reason = "balance: выход недоступен"
		}
		if err := p.st.SetClientExit(ctx, store.ClientExit{
			ProfileID: prof.ID, LinkID: best.link.ID, Reason: reason,
			AssignedAt: time.Now().Unix(),
		}); err != nil {
			continue
		}
		counts[best.link.ID]++
		byProfile[prof.ID] = store.ClientExit{ProfileID: prof.ID, LinkID: best.link.ID}
		changed = true
	}

	// 2. Пропорциональная балансировка: не больше двух миграций за проход,
	// чтобы не рвать много сессий сразу.
	total := 0
	for _, prof := range profiles {
		if a, ok := byProfile[prof.ID]; ok && a.Manual {
			total++
		}
	}
	movable := make([]store.Profile, 0, len(profiles))
	for _, prof := range profiles {
		a, ok := byProfile[prof.ID]
		if !ok || !a.Manual {
			movable = append(movable, prof)
		}
	}
	total += len(movable)
	if total == 0 {
		return changed
	}
	sumCap := 0.0
	for _, c := range healthy {
		sumCap += c.capacity
	}
	if sumCap <= 0 {
		return changed
	}

	for attempt := 0; attempt < 2; attempt++ {
		var over *exitCandidate
		var under *exitCandidate
		overScore, underScore := 0.0, 0.0
		for i := range healthy {
			c := &healthy[i]
			target := float64(total) * c.capacity / sumCap
			score := float64(counts[c.link.ID]) - target
			if score > overScore {
				overScore, over = score, c
			}
			if score < underScore {
				underScore, under = score, c
			}
		}
		if over == nil || under == nil || overScore < 1 {
			break
		}
		var move *store.Profile
		for i := range movable {
			prof := &movable[i]
			if a, ok := byProfile[prof.ID]; ok && a.LinkID == over.link.ID && !a.Manual {
				move = prof
				break
			}
		}
		if move == nil {
			break
		}
		if err := p.st.SetClientExit(ctx, store.ClientExit{
			ProfileID: move.ID, LinkID: under.link.ID,
			Reason:     "balance: пропускная способность",
			AssignedAt: time.Now().Unix(),
		}); err != nil {
			break
		}
		counts[over.link.ID]--
		counts[under.link.ID]++
		byProfile[move.ID] = store.ClientExit{ProfileID: move.ID, LinkID: under.link.ID}
		changed = true
	}
	return changed
}

// assignNewProfile закрепляет нового клиента за лучшим выходом сразу,
// не дожидаясь следующего прохода планировщика.
func (p *Panel) assignNewProfile(ctx context.Context, prof *store.Profile) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return
	}
	var chain *store.Chain
	for i := range chains {
		if chains[i].EntryNodeID == prof.NodeID && chains[i].Balance && len(chains[i].LinkIDs) > 1 {
			chain = &chains[i]
			break
		}
	}
	if chain == nil {
		return
	}
	cands := p.exitCandidates(ctx, chain)
	counts := map[int64]int{}
	if profiles, err := p.st.ActiveProfilesByNodeEnabled(ctx, prof.NodeID); err == nil {
		active := make(map[int64]bool, len(profiles))
		for _, p := range profiles {
			active[p.ID] = true
		}
		if all, err := p.st.ClientExits(ctx); err == nil {
			for _, a := range all {
				if active[a.ProfileID] {
					counts[a.LinkID]++
				}
			}
		}
	}
	best := pickExit(cands, counts)
	if best == nil {
		return
	}
	if err := p.st.SetClientExit(ctx, store.ClientExit{
		ProfileID: prof.ID, LinkID: best.link.ID, Reason: "balance: новый клиент",
		AssignedAt: time.Now().Unix(),
	}); err != nil {
		p.log.Debug("не удалось закрепить клиента за выходом", "profile", prof.ID, "error", err)
	}
}
