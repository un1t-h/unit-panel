package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpnpanel/internal/awg"
	"vpnpanel/internal/protocol"
	"vpnpanel/internal/secret"
	"vpnpanel/internal/store"
)

func secretToken(n int) (string, error) { return secret.Token(n) }
func hashToken(s string) string         { return secret.HashToken(s) }

// profileView — профиль в ответе API.
type profileView struct {
	ID          int64  `json:"id"`
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Protocol    string `json:"protocol"`
	Label       string `json:"label"`
	Address     string `json:"address"`
	PublicKey   string `json:"public_key"`
	Obfuscation string `json:"obfuscation"`
	Endpoint    string `json:"endpoint"`
	Revoked     bool   `json:"revoked"`
	CreatedAt   string `json:"created_at"`

	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	LastHandshake string `json:"last_handshake,omitempty"`
}

func (p *Panel) profilesView(ctx context.Context, clientID int64) ([]profileView, error) {
	profiles, err := p.st.ProfilesByClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	nodes, _ := p.st.Nodes(ctx)
	nodeNames := map[int64]string{}
	nodeAddrs := map[int64]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
		nodeAddrs[n.ID] = n.Address
	}
	statsByNode := map[int64]map[int64]store.ClientStat{}
	out := make([]profileView, 0, len(profiles))
	for _, prof := range profiles {
		stats, ok := statsByNode[prof.NodeID]
		if !ok {
			stats, _ = p.st.LatestClientStats(ctx, prof.NodeID)
			statsByNode[prof.NodeID] = stats
		}
		v := profileView{
			ID:          prof.ID,
			NodeID:      prof.NodeID,
			NodeName:    nodeNames[prof.NodeID],
			Protocol:    prof.Protocol,
			Label:       prof.Label,
			Address:     prof.Address,
			PublicKey:   prof.PublicKey,
			Obfuscation: prof.Obfuscation,
			Revoked:     prof.RevokedAt.Valid,
			CreatedAt:   time.Unix(prof.CreatedAt, 0).UTC().Format(time.RFC3339),
		}
		if svc, err := p.st.NodeService(ctx, prof.NodeID, awgServiceName); err == nil {
			v.Endpoint = publicEndpoint(nodeAddrs[prof.NodeID], svc.Port)
		}
		if st, ok := stats[prof.ID]; ok {
			v.RxBytes = st.RxBytes
			v.TxBytes = st.TxBytes
			if st.HandshakeAt > 0 {
				v.LastHandshake = time.Unix(st.HandshakeAt, 0).UTC().Format(time.RFC3339)
			}
		}
		out = append(out, v)
	}
	return out, nil
}

func (p *Panel) handleClientsList(w http.ResponseWriter, r *http.Request) {
	clients, err := p.st.Clients(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать клиентов")
		return
	}
	out := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		profiles, err := p.profilesView(r.Context(), c.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "профили клиента")
			return
		}
		out = append(out, map[string]any{
			"id":         c.ID,
			"name":       c.Name,
			"notes":      c.Notes,
			"enabled":    c.Enabled,
			"created_at": time.Unix(c.CreatedAt, 0).UTC().Format(time.RFC3339),
			"profiles":   profiles,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

type createClientRequest struct {
	Name        string `json:"name"`
	Notes       string `json:"notes"`
	NodeID      int64  `json:"node_id"`
	Obfuscation string `json:"obfuscation"`
}

func (p *Panel) handleClientCreate(w http.ResponseWriter, r *http.Request) {
	var req createClientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	client, profile, err := p.CreateClient(r.Context(), req.Name, req.Notes, req.NodeID, req.Obfuscation)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "не на связи") {
			status = http.StatusServiceUnavailable
		}
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "уже есть") {
			status = http.StatusConflict
		}
		writeErr(w, status, "create_failed", err.Error())
		return
	}
	p.audit(r, "client.create", client.Name, "ok", "")
	writeJSON(w, http.StatusCreated, map[string]any{
		"client":  map[string]any{"id": client.ID, "name": client.Name},
		"profile": map[string]any{"id": profile.ID, "address": profile.Address},
	})
}

func (p *Panel) handleClientDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	client, err := p.st.Client(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "клиент не найден")
		return
	}
	profiles, err := p.profilesView(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "профили клиента")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       client.ID,
		"name":     client.Name,
		"notes":    client.Notes,
		"enabled":  client.Enabled,
		"profiles": profiles,
	})
}

func (p *Panel) handleClientEnable(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	if _, err := p.st.Client(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "клиент не найден")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if err := p.SetClientEnabled(r.Context(), id, req.Enabled); err != nil {
		writeErr(w, http.StatusBadGateway, "apply_failed", err.Error())
		return
	}
	action := "client.disable"
	if req.Enabled {
		action = "client.enable"
	}
	p.audit(r, action, strconv.FormatInt(id, 10), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}

func (p *Panel) handleClientDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	confirm := r.URL.Query().Get("confirm_name")
	if confirm == "" {
		var body struct {
			ConfirmName string `json:"confirm_name"`
		}
		_ = decodeJSON(r, &body)
		confirm = body.ConfirmName
	}
	client, err := p.st.Client(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "клиент не найден")
		return
	}
	if confirm != client.Name {
		writeErr(w, http.StatusBadRequest, "confirm_required", "введите имя клиента для подтверждения")
		return
	}
	profiles, _ := p.st.ProfilesByClient(r.Context(), id)
	nodeIDs := map[int64]bool{}
	for _, prof := range profiles {
		nodeIDs[prof.NodeID] = true
	}
	if err := p.st.DeleteClient(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось удалить клиента")
		return
	}
	for nodeID := range nodeIDs {
		if _, err := p.ApplyNode(r.Context(), nodeID); err != nil {
			p.log.Warn("узел не обновился после удаления клиента", "node", nodeID, "error", err)
		}
	}
	p.audit(r, "client.delete", client.Name, "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type addProfileRequest struct {
	NodeID      int64  `json:"node_id"`
	Label       string `json:"label"`
	Obfuscation string `json:"obfuscation"`
}

func (p *Panel) handleProfileAdd(w http.ResponseWriter, r *http.Request) {
	clientID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req addProfileRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	prof, err := p.AddProfile(r.Context(), clientID, req.NodeID, req.Label, req.Obfuscation)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "не найден") || strings.Contains(err.Error(), "не является") ||
			strings.Contains(err.Error(), "метка") {
			status = http.StatusBadRequest
		}
		if strings.Contains(err.Error(), "не на связи") {
			status = http.StatusServiceUnavailable
		}
		writeErr(w, status, "profile_failed", err.Error())
		return
	}
	p.audit(r, "profile.add", strconv.FormatInt(prof.ID, 10), "ok", req.Label)
	writeJSON(w, http.StatusCreated, map[string]any{"id": prof.ID, "address": prof.Address, "label": prof.Label})
}

func (p *Panel) handleProfileRename(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req struct {
		Label string `json:"label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > 64 {
		writeErr(w, http.StatusBadRequest, "bad_label", "метка профиля: не более 64 символов")
		return
	}
	if _, err := p.st.Profile(r.Context(), id); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "профиль не найден")
		return
	}
	if err := p.st.SetProfileLabel(r.Context(), id, label); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить метку")
		return
	}
	p.audit(r, "profile.rename", strconv.FormatInt(id, 10), "ok", label)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "label": label})
}

func (p *Panel) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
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
	if err := p.st.DeleteProfile(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось удалить профиль")
		return
	}
	if _, err := p.ApplyNode(r.Context(), prof.NodeID); err != nil {
		p.log.Warn("узел не обновился после удаления профиля", "node", prof.NodeID, "error", err)
	}
	p.audit(r, "profile.delete", strconv.FormatInt(id, 10), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (p *Panel) handleProfileRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	if err := p.RevokeProfile(r.Context(), id); err != nil {
		writeErr(w, http.StatusBadGateway, "revoke_failed", err.Error())
		return
	}
	p.audit(r, "profile.revoke", strconv.FormatInt(id, 10), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (p *Panel) handleProfileConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	conf, prof, err := p.ClientConfig(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "config_failed", err.Error())
		return
	}
	key := prof.PublicKey
	if len(key) > 6 {
		key = key[:6]
	}
	p.audit(r, "profile.config", strconv.FormatInt(id, 10), "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"conf":       conf,
		"address":    prof.Address,
		"profile_id": prof.ID,
		"filename":   "vpn-" + sanitizeName(key) + ".conf",
	})
}

func (p *Panel) handleProfileQR(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	conf, _, err := p.ClientConfig(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "config_failed", err.Error())
		return
	}
	png, err := p.QRPNG(conf, 512)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "qr_failed", err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

type shareRequest struct {
	TTLMinutes int `json:"ttl_minutes"`
	MaxUses    int `json:"max_uses"`
}

func (p *Panel) handleProfileShare(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req shareRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.TTLMinutes <= 0 {
		req.TTLMinutes = 60
	}
	if req.TTLMinutes > 30*24*60 {
		writeErr(w, http.StatusBadRequest, "bad_ttl", "срок действия не больше 30 дней")
		return
	}
	token, link, err := p.CreateShareLink(r.Context(), id, time.Duration(req.TTLMinutes)*time.Minute, req.MaxUses)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "share_failed", err.Error())
		return
	}
	p.audit(r, "profile.share", strconv.FormatInt(id, 10), "ok", fmt.Sprintf("ttl=%dм uses=%d", req.TTLMinutes, req.MaxUses))
	writeJSON(w, http.StatusCreated, map[string]any{
		"path":       "/s/" + token,
		"expires_at": time.Unix(link.ExpiresAt, 0).UTC().Format(time.RFC3339),
		"max_uses":   link.MaxUses,
	})
}

// handleSharePage отдаёт страницу передачи конфигурации (без авторизации).
func (p *Panel) handleSharePage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	link, err := p.lookupShare(r, token)
	if err != nil {
		p.renderShareError(w, err)
		return
	}
	prof, err := p.st.Profile(r.Context(), link.ProfileID)
	if err != nil || prof.RevokedAt.Valid {
		p.renderShareError(w, errShareGone)
		return
	}
	page := strings.NewReplacer(
		"{{TOKEN}}", token,
		"{{EXPIRES}}", html.EscapeString(time.Unix(link.ExpiresAt, 0).Format("02.01.2006 15:04")),
	).Replace(sharePageHTML)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(page))
}

// handleShareConfig отдаёт файл конфигурации по ссылке.
func (p *Panel) handleShareConfig(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	link, err := p.lookupShare(r, token)
	if err != nil {
		p.renderShareError(w, err)
		return
	}
	conf, prof, err := p.ClientConfig(r.Context(), link.ProfileID)
	if err != nil {
		p.renderShareError(w, errShareGone)
		return
	}
	if _, err := p.st.UseShareLink(r.Context(), hashToken(token)); err != nil {
		p.renderShareError(w, err)
		return
	}
	name := "vpn-" + strconv.FormatInt(prof.ID, 10) + ".conf"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(conf))
	_ = p.st.AddEvent(r.Context(), "share.download", "info", "Конфигурация скачана по ссылке",
		fmt.Sprintf("profile=%d ip=%s", prof.ID, p.clientIP(r)))
}

// handleShareQR отдаёт QR-код по ссылке.
func (p *Panel) handleShareQR(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	link, err := p.lookupShare(r, token)
	if err != nil {
		p.renderShareError(w, err)
		return
	}
	conf, _, err := p.ClientConfig(r.Context(), link.ProfileID)
	if err != nil {
		p.renderShareError(w, errShareGone)
		return
	}
	png, err := p.QRPNG(conf, 640)
	if err != nil {
		p.renderShareError(w, errShareGone)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(png)
}

var (
	errShareGone    = fmt.Errorf("ссылка недействительна")
	errShareExpired = fmt.Errorf("срок действия ссылки истёк")
	errShareUsed    = fmt.Errorf("ссылка уже использована")
)

func shareExhausted(link *store.ShareLink) bool {
	return link != nil && link.MaxUses > 0 && link.Uses >= link.MaxUses
}

func (p *Panel) lookupShare(r *http.Request, token string) (*store.ShareLink, error) {
	if token == "" {
		return nil, errShareGone
	}
	var link store.ShareLink
	row := p.st.DB().QueryRowContext(r.Context(),
		`SELECT token_hash, profile_id, created_at, expires_at, max_uses, uses FROM share_link WHERE token_hash = ?`,
		hashToken(token))
	if err := row.Scan(&link.TokenHash, &link.ProfileID, &link.CreatedAt,
		&link.ExpiresAt, &link.MaxUses, &link.Uses); err != nil {
		return nil, errShareGone
	}
	if link.ExpiresAt < time.Now().Unix() {
		return nil, errShareExpired
	}
	// После исчерпания лимита страница и QR должны быть недоступны, иначе
	// «одноразовая» ссылка продолжает отдавать конфигурацию до TTL.
	if shareExhausted(&link) {
		return nil, errShareUsed
	}
	return &link, nil
}

func (p *Panel) renderShareError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	msg := "Ссылка недействительна или устарела."
	switch {
	case errors.Is(err, errShareExpired):
		msg = "Срок действия ссылки истёк. Попросите администратора выдать новую."
	case errors.Is(err, errShareUsed):
		msg = "Ссылка уже использована. Попросите администратора выдать новую."
	}
	_, _ = w.Write([]byte(shareErrorHTML(msg)))
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "profile"
	}
	return b.String()
}

// handleNodeServices показывает сервисы узла (для страницы узла).
func (p *Panel) handleNodeServices(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	services, err := p.st.NodeServices(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать сервисы")
		return
	}
	nodes, _ := p.st.Nodes(r.Context())
	addr := ""
	for _, n := range nodes {
		if n.ID == id {
			addr = n.Address
		}
	}
	out := make([]map[string]any, 0, len(services))
	for _, s := range services {
		out = append(out, map[string]any{
			"id":          s.ID,
			"type":        s.Type,
			"name":        s.Name,
			"port":        s.Port,
			"proto":       s.Proto,
			"subnet":      s.Subnet,
			"mtu":         s.MTU,
			"state":       s.State,
			"container":   s.Container,
			"endpoint":    publicEndpoint(addr, s.Port),
			"obfuscation": s.Obfuscation,
		})
	}
	rev, _ := p.st.LastRevision(r.Context(), id)
	var revision any
	if rev != nil {
		revision = map[string]any{
			"number":     rev.Number,
			"status":     rev.Status,
			"error":      rev.Error,
			"created_at": time.Unix(rev.CreatedAt, 0).UTC().Format(time.RFC3339),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": out, "revision": revision})
}

// handleNodeApply принудительно применяет ревизию.
func (p *Panel) handleNodeApply(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	rev, err := p.ApplyNode(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "apply_failed", err.Error())
		return
	}
	p.audit(r, "node.apply", strconv.FormatInt(id, 10), "ok", fmt.Sprintf("revision=%d", rev.Number))
	writeJSON(w, http.StatusOK, map[string]any{"revision": rev.Number, "status": "applied"})
}

// handleNodeAWGDump отдаёт сырой вывод `awg show <if> dump` (диагностика).
func (p *Panel) handleNodeAWGDump(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	svc, err := p.st.NodeService(r.Context(), id, awgServiceName)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no_service", "на узле нет сервиса AmneziaWG")
		return
	}
	res, err := p.hub.call(r.Context(), id, "awg.dump", map[string]string{
		"container": firstNonEmpty(svc.Container, awgContainer),
		"iface":     svc.Name,
	}, 15*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	var data protocol.LogsData
	_ = json.Unmarshal(res.Data, &data)
	writeJSON(w, http.StatusOK, map[string]any{"dump": data.Lines, "peers": awg.ParseDump(data.Lines)})
}
