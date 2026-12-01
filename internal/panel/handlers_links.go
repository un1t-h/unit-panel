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

// API-представление звена в цепочке.
type chainLinkRequest struct {
	LinkID  int64 `json:"link_id"`
	Weight  int   `json:"weight"`
	Enabled *bool `json:"enabled"`
}

// chainLinksFromRequest проверяет звенья цепочки и нормализует веса.
func (p *Panel) chainLinksFromRequest(ctx context.Context, entryID int64, reqs []chainLinkRequest) ([]store.ChainLink, error) {
	if len(reqs) == 0 {
		return nil, errors.New("нужно хотя бы одно звено")
	}
	out := make([]store.ChainLink, 0, len(reqs))
	seen := map[int64]bool{}
	enabled := 0
	for i, req := range reqs {
		if req.LinkID <= 0 || seen[req.LinkID] {
			return nil, errors.New("повторяющееся или некорректное звено")
		}
		seen[req.LinkID] = true
		link, err := p.st.Link(ctx, req.LinkID)
		if err != nil {
			return nil, errors.New("звено не найдено")
		}
		if link.EntryNodeID != entryID {
			return nil, errors.New("звено относится к другому входному узлу")
		}
		weight := req.Weight
		if weight <= 0 {
			weight = 1
		}
		if weight > 100 {
			weight = 100
		}
		on := true
		if req.Enabled != nil {
			on = *req.Enabled
		}
		if on {
			enabled++
		}
		out = append(out, store.ChainLink{LinkID: req.LinkID, Position: i, Weight: weight, Enabled: on})
	}
	if enabled == 0 {
		return nil, errors.New("нужно включить хотя бы одно звено")
	}
	return out, nil
}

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
		linkMeta := make([]map[string]any, 0, len(c.Links))
		for _, cl := range c.Links {
			linkMeta = append(linkMeta, map[string]any{
				"link_id": cl.LinkID, "position": cl.Position,
				"weight": cl.Weight, "enabled": cl.Enabled,
			})
		}
		chainViews = append(chainViews, map[string]any{
			"id":              c.ID,
			"name":            c.Name,
			"entry_node_id":   c.EntryNodeID,
			"exit_node_id":    c.ExitNodeID,
			"mode":            c.Mode,
			"on_failure":      c.OnFailure,
			"balance":         c.Balance,
			"links":           c.LinkIDs,
			"link_meta":       linkMeta,
			"backup_chain_id": backupID,
			"active":          active != nil && active.ID == c.ID,
		})
	}
	health, _ := p.st.ExitHealthAll(r.Context())
	healthOut := make([]map[string]any, 0, len(health))
	for _, h := range health {
		healthOut = append(healthOut, map[string]any{
			"link_id": h.LinkID, "rtt_ms": h.RTTMs, "download_kbps": h.DownloadKbps,
			"upload_kbps": h.UploadKbps, "cpu_percent": h.CPUPercent, "load1": h.Load1,
			"checked_at": unixToRFC(h.CheckedAt), "error": h.Error,
		})
	}
	assignments, _ := p.st.ClientExits(r.Context())
	assignOut := make([]map[string]any, 0, len(assignments))
	assignmentByProfile := map[int64]store.ClientExit{}
	for _, a := range assignments {
		assignmentByProfile[a.ProfileID] = a
		assignOut = append(assignOut, map[string]any{
			"profile_id": a.ProfileID, "link_id": a.LinkID, "manual": a.Manual,
			"reason": a.Reason, "assigned_at": unixToRFC(a.AssignedAt),
		})
	}

	// Клиенты на графе: только активные профили входных узлов, которые
	// реально привязаны к выходу активной цепочки.
	activeByEntry := map[int64]*store.Chain{}
	for i := range chains {
		c := &chains[i]
		if active := p.activeChainFor(r.Context(), c.EntryNodeID, chains); active != nil && active.ID == c.ID {
			activeByEntry[c.EntryNodeID] = c
		}
	}
	profiles, _ := p.st.ActiveClientProfiles(r.Context())
	now := time.Now().Unix()
	clientProfiles := make([]map[string]any, 0, len(profiles))
	for _, prof := range profiles {
		chain := activeByEntry[prof.NodeID]
		if chain == nil {
			continue
		}
		linkID := int64(0)
		if a, ok := assignmentByProfile[prof.ProfileID]; ok && chainHasLink(chain, a.LinkID) {
			linkID = a.LinkID
		} else if len(chain.LinkIDs) > 0 {
			linkID = chain.LinkIDs[0]
		}
		if linkID == 0 {
			continue
		}
		online := prof.LastHandshake > 0 && now-prof.LastHandshake < 180
		clientProfiles = append(clientProfiles, map[string]any{
			"profile_id": prof.ProfileID, "client_id": prof.ClientID,
			"client_name": prof.ClientName, "label": prof.Label,
			"address": prof.Address, "node_id": prof.NodeID, "link_id": linkID,
			"online": online, "last_handshake": unixToRFC(prof.LastHandshake),
			"rx_bytes": prof.RxBytes, "tx_bytes": prof.TxBytes,
			"rx_bps": prof.RxBps, "tx_bps": prof.TxBps,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":           nodeViews,
		"links":           links,
		"chains":          chainViews,
		"exit_health":     healthOut,
		"client_exits":    assignOut,
		"client_profiles": clientProfiles,
	})
}

type createChainRequest struct {
	Name          string             `json:"name"`
	EntryNodeID   int64              `json:"entry_node_id"`
	ExitNodeID    int64              `json:"exit_node_id"`
	LinkIDs       []int64            `json:"link_ids"`
	Links         []chainLinkRequest `json:"links"`
	Balance       bool               `json:"balance"`
	Mode          string             `json:"mode"`
	OnFailure     string             `json:"on_failure"`
	BackupChainID int64              `json:"backup_chain_id"`
}

func (p *Panel) handleChainCreate(w http.ResponseWriter, r *http.Request) {
	var req createChainRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Name == "" || (len(req.LinkIDs) == 0 && len(req.Links) == 0) {
		writeErr(w, http.StatusBadRequest, "bad_request", "нужны имя и хотя бы одно звено")
		return
	}
	reqs := req.Links
	if len(reqs) == 0 {
		reqs = make([]chainLinkRequest, 0, len(req.LinkIDs))
		for _, id := range req.LinkIDs {
			reqs = append(reqs, chainLinkRequest{LinkID: id})
		}
	}
	links, err := p.chainLinksFromRequest(r.Context(), req.EntryNodeID, reqs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_links", err.Error())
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
		Balance:     req.Balance,
		Links:       links,
	}
	for _, cl := range links {
		if cl.Enabled {
			created.LinkIDs = append(created.LinkIDs, cl.LinkID)
		}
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
	Mode          string             `json:"mode"`
	OnFailure     string             `json:"on_failure"`
	BackupChainID *int64             `json:"backup_chain_id"`
	Balance       *bool              `json:"balance"`
	LinkIDs       []int64            `json:"link_ids"`
	Links         []chainLinkRequest `json:"links"`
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
	if req.Balance != nil {
		chain.Balance = *req.Balance
	}
	if req.Links != nil || req.LinkIDs != nil {
		reqs := req.Links
		if reqs == nil {
			// Короткая форма link_ids сохраняет веса уже известных звеньев.
			known := map[int64]chainLinkRequest{}
			for _, cl := range chain.Links {
				known[cl.LinkID] = chainLinkRequest{LinkID: cl.LinkID, Weight: cl.Weight}
			}
			for _, id := range req.LinkIDs {
				cl := known[id]
				cl.LinkID = id
				reqs = append(reqs, cl)
			}
		}
		links, err := p.chainLinksFromRequest(r.Context(), chain.EntryNodeID, reqs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_links", err.Error())
			return
		}
		if err := p.st.SetChainLinks(r.Context(), chain.ID, links); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить звенья цепочки")
			return
		}
		chain.Links = links
		chain.LinkIDs = chain.LinkIDs[:0]
		for _, cl := range links {
			if cl.Enabled {
				chain.LinkIDs = append(chain.LinkIDs, cl.LinkID)
			}
		}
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
		"balance": chain.Balance, "link_ids": chain.LinkIDs,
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
