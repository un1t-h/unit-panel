package panel

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"vpnpanel/internal/store"
)

// linkView — звено в ответе API.
type linkView struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	EntryID   int64  `json:"entry_node_id"`
	EntryName string `json:"entry_name"`
	ExitID    int64  `json:"exit_node_id"`
	ExitName  string `json:"exit_name"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	State     string `json:"state"`
	Endpoint  string `json:"endpoint"`
	CreatedAt string `json:"created_at"`
}

func (p *Panel) linksView(r *http.Request) ([]linkView, error) {
	links, err := p.st.Links(r.Context())
	if err != nil {
		return nil, err
	}
	nodes, _ := p.st.Nodes(r.Context())
	names := map[int64]string{}
	addrs := map[int64]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
		addrs[n.ID] = n.Address
	}
	out := make([]linkView, 0, len(links))
	for _, l := range links {
		out = append(out, linkView{
			ID:        l.ID,
			Name:      l.Name,
			EntryID:   l.EntryNodeID,
			EntryName: names[l.EntryNodeID],
			ExitID:    l.ExitNodeID,
			ExitName:  names[l.ExitNodeID],
			Port:      l.Port,
			Username:  l.Username,
			State:     l.State,
			Endpoint:  publicEndpoint(addrs[l.ExitNodeID], l.Port),
			CreatedAt: time.Unix(l.CreatedAt, 0).UTC().Format(time.RFC3339),
		})
	}
	return out, nil
}

func (p *Panel) handleLinksList(w http.ResponseWriter, r *http.Request) {
	links, err := p.linksView(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать звенья")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"links": links})
}

type createLinkRequest struct {
	Name         string `json:"name"`
	EntryNodeID  int64  `json:"entry_node_id"`
	ExitNodeID   int64  `json:"exit_node_id"`
	Port         int    `json:"port"`
	ListenMode   string `json:"listen_mode"`
	AllowPrivate bool   `json:"allow_private"`
}

func (p *Panel) handleLinkCreate(w http.ResponseWriter, r *http.Request) {
	var req createLinkRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	link, err := p.CreateLink(r.Context(), req.Name, req.EntryNodeID, req.ExitNodeID,
		req.Port, req.ListenMode, req.AllowPrivate)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "link_failed", err.Error())
		return
	}
	p.audit(r, "link.create", link.Name, "ok", "")
	writeJSON(w, http.StatusCreated, map[string]any{"id": link.ID, "state": link.State})
}

func (p *Panel) handleLinkDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	if err := p.DeleteLink(r.Context(), id); err != nil {
		writeErr(w, http.StatusBadGateway, "delete_failed", err.Error())
		return
	}
	p.audit(r, "link.delete", strconv.FormatInt(id, 10), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleTopology отдаёт узлы, звенья и цепочки одним ответом.
func (p *Panel) handleTopology(w http.ResponseWriter, r *http.Request) {
	nodes, err := p.st.Nodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать узлы")
		return
	}
	nodeViews := make([]nodeView, 0, len(nodes))
	for _, n := range nodes {
		nodeViews = append(nodeViews, p.nodeToView(n))
	}
	links, _ := p.linksView(r)
	chains, _ := p.st.Chains(r.Context())
	chainViews := make([]map[string]any, 0, len(chains))
	for _, c := range chains {
		var backupID any
		if c.BackupChainID.Valid {
			backupID = c.BackupChainID.Int64
		}
		active := p.activeChainFor(r.Context(), c.EntryNodeID, chains)
		chainViews = append(chainViews, map[string]any{
			"id":              c.ID,
			"name":            c.Name,
			"entry_node_id":   c.EntryNodeID,
			"exit_node_id":    c.ExitNodeID,
			"mode":            c.Mode,
			"on_failure":      c.OnFailure,
			"links":           c.LinkIDs,
			"backup_chain_id": backupID,
			"active":          active != nil && active.ID == c.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":  nodeViews,
		"links":  links,
		"chains": chainViews,
	})
}

type createChainRequest struct {
	Name          string  `json:"name"`
	EntryNodeID   int64   `json:"entry_node_id"`
	ExitNodeID    int64   `json:"exit_node_id"`
	LinkIDs       []int64 `json:"link_ids"`
	Mode          string  `json:"mode"`
	OnFailure     string  `json:"on_failure"`
	BackupChainID int64   `json:"backup_chain_id"`
}

func (p *Panel) handleChainCreate(w http.ResponseWriter, r *http.Request) {
	var req createChainRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Name == "" || len(req.LinkIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "bad_request", "нужны имя и хотя бы одно звено")
		return
	}
	if req.Mode != store.ModeRUDirect && req.Mode != store.ModeBlockedOnly {
		req.Mode = store.ModeBlockedOnly
	}
	if req.OnFailure != store.FailClosed && req.OnFailure != store.FailOpen {
		req.OnFailure = store.FailClosed
	}
	created := store.Chain{
		Name:        req.Name,
		EntryNodeID: req.EntryNodeID,
		ExitNodeID:  req.ExitNodeID,
		Mode:        req.Mode,
		OnFailure:   req.OnFailure,
		LinkIDs:     req.LinkIDs,
	}
	if req.BackupChainID > 0 {
		if err := p.checkBackupChain(r.Context(), 0, req.EntryNodeID, req.BackupChainID); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_backup", err.Error())
			return
		}
		created.BackupChainID.Valid = true
		created.BackupChainID.Int64 = req.BackupChainID
	}
	chain, err := p.st.CreateChain(r.Context(), created)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "chain_failed", err.Error())
		return
	}
	p.audit(r, "chain.create", chain.Name, "ok", "")
	p.reapplyEntryNodeAsync(chain.EntryNodeID, "chain.create")
	writeJSON(w, http.StatusCreated, map[string]any{"id": chain.ID, "mode": chain.Mode})
}

type updateChainRequest struct {
	Mode          string `json:"mode"`
	OnFailure     string `json:"on_failure"`
	BackupChainID *int64 `json:"backup_chain_id"`
}

func (p *Panel) handleChainUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	chain, err := p.st.Chain(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "цепочка не найдена")
		return
	}
	var req updateChainRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Mode == store.ModeRUDirect || req.Mode == store.ModeBlockedOnly {
		chain.Mode = req.Mode
	}
	if req.OnFailure == store.FailClosed || req.OnFailure == store.FailOpen {
		chain.OnFailure = req.OnFailure
	}
	newBackup := chain.BackupChainID
	if req.BackupChainID != nil {
		if *req.BackupChainID == 0 {
			newBackup.Valid = false
		} else {
			if err := p.checkBackupChain(r.Context(), id, chain.EntryNodeID, *req.BackupChainID); err != nil {
				writeErr(w, http.StatusBadRequest, "bad_backup", err.Error())
				return
			}
			newBackup.Valid = true
			newBackup.Int64 = *req.BackupChainID
		}
		chain.BackupChainID = newBackup
	}
	if err := p.st.UpdateChain(r.Context(), *chain); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить цепочку")
		return
	}
	p.audit(r, "chain.update", chain.Name, "ok", chain.Mode+" "+chain.OnFailure)
	p.reapplyEntryNodeAsync(chain.EntryNodeID, "chain.update")
	var backupID any
	if chain.BackupChainID.Valid {
		backupID = chain.BackupChainID.Int64
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": chain.Mode, "on_failure": chain.OnFailure, "backup_chain_id": backupID,
	})
}

// checkBackupChain проверяет, что резервная цепочка подходит: тот же входной узел,
// другой выход и не она сама.
func (p *Panel) checkBackupChain(ctx context.Context, selfID, entryNodeID, backupID int64) error {
	if backupID == selfID {
		return errors.New("цепочка не может быть резервом для самой себя")
	}
	backup, err := p.st.Chain(ctx, backupID)
	if err != nil {
		return errors.New("резервная цепочка не найдена")
	}
	if backup.EntryNodeID != entryNodeID {
		return errors.New("у резервной цепочки другой входной узел — переключение невозможно")
	}
	if backup.ExitNodeID == 0 {
		return errors.New("у резервной цепочки нет выходного узла")
	}
	if other, err := p.st.Chain(ctx, selfID); err == nil && other.ExitNodeID == backup.ExitNodeID {
		return errors.New("резервная цепочка ведёт через тот же выходной узел")
	}
	return nil
}

func (p *Panel) handleChainDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	chain, err := p.st.Chain(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "цепочка не найдена")
		return
	}
	if err := p.st.DeleteChain(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось удалить цепочку")
		return
	}
	p.audit(r, "chain.delete", strconv.FormatInt(id, 10), "ok", "")
	p.reapplyEntryNodeAsync(chain.EntryNodeID, "chain.delete")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
