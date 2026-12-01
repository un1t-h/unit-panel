package panel

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"vpnpanel/internal/store"
)

// handleExitHistory отдаёт историю throughput/health выходов.
func (p *Panel) handleExitHistory(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	to, err := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if err != nil || to <= 0 || to > now+300 {
		to = now
	}
	from, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	if err != nil || from <= 0 || from >= to {
		from = to - 6*3600
	}
	if to-from > 30*24*3600 {
		from = to - 30*24*3600
	}
	samples, err := p.st.ExitSamples(r.Context(), from, to)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать историю выходов")
		return
	}
	out := make([]map[string]any, 0, len(samples))
	for _, s := range samples {
		out = append(out, map[string]any{
			"link_id": s.LinkID, "at": s.At, "rtt_ms": s.RTTMs,
			"download_kbps": s.DownloadKbps, "cpu_percent": s.CPUPercent, "load1": s.Load1,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"from": from, "to": to, "samples": out})
}

// handleProfileExitSet закрепляет профиль за выходом вручную.
func (p *Panel) handleProfileExitSet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req struct {
		LinkID int64 `json:"link_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.LinkID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad_link", "нужен link_id")
		return
	}
	prof, err := p.st.Profile(r.Context(), id)
	if err != nil || prof.RevokedAt.Valid {
		writeErr(w, http.StatusNotFound, "not_found", "профиль не найден")
		return
	}
	link, err := p.st.Link(r.Context(), req.LinkID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "звено не найдено")
		return
	}
	if link.EntryNodeID != prof.NodeID {
		writeErr(w, http.StatusBadRequest, "bad_link", "звено относится к другому входному узлу")
		return
	}
	chains, err := p.st.Chains(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать цепочки")
		return
	}
	chain := p.activeChainFor(r.Context(), prof.NodeID, chains)
	if chain == nil || !chainHasLink(chain, link.ID) {
		writeErr(w, http.StatusBadRequest, "bad_link", "звено не входит в активную цепочку")
		return
	}
	if err := p.st.SetClientExit(r.Context(), store.ClientExit{
		ProfileID: prof.ID, LinkID: link.ID, Reason: "manual", Manual: true,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить закрепление")
		return
	}
	p.audit(r, "profile.exit_set", strconv.FormatInt(prof.ID, 10), "ok",
		"link="+strconv.FormatInt(link.ID, 10))
	p.reapplyEntryNodeAsync(prof.NodeID, "profile.exit_set")
	writeJSON(w, http.StatusOK, map[string]any{"profile_id": prof.ID, "link_id": link.ID})
}

// handleProfileExitClear снимает ручное закрепление.
func (p *Panel) handleProfileExitClear(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	prof, err := p.st.Profile(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "профиль не найден")
		return
	}
	if err := p.st.ClearClientExit(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось снять закрепление")
		return
	}
	p.audit(r, "profile.exit_clear", strconv.FormatInt(id, 10), "ok", "")
	p.reapplyEntryNodeAsync(prof.NodeID, "profile.exit_clear")
	// Сразу возвращаем профиль в автоматическую балансировку, не ожидая
	// следующего минутного прохода.
	go p.balanceOnce(context.Background())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func chainHasLink(chain *store.Chain, linkID int64) bool {
	for _, id := range chain.LinkIDs {
		if id == linkID {
			return true
		}
	}
	return false
}
