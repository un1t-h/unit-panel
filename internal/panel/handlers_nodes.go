package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpnpanel/internal/protocol"
	"vpnpanel/internal/store"
)

// nodeView — узел в ответе API.
type nodeView struct {
	ID            int64           `json:"id"`
	Name          string          `json:"name"`
	Address       string          `json:"address"`
	PublicAddress string          `json:"public_address"`
	ClientHost    string          `json:"client_host"`
	SSHPort       int             `json:"ssh_port"`
	SSHUser       string          `json:"ssh_user"`
	SSHAuth       string          `json:"ssh_auth"`
	HasSSHSecret  bool            `json:"has_ssh_secret"`
	Fingerprint   string          `json:"host_fingerprint"`
	Roles         []string        `json:"roles"`
	Status        string          `json:"status"`
	StatusMessage string          `json:"status_message"`
	AgentVersion  string          `json:"agent_version"`
	Protocol      int             `json:"protocol_version"`
	OS            string          `json:"os"`
	Arch          string          `json:"arch"`
	Kernel        string          `json:"kernel"`
	DockerVersion string          `json:"docker_version"`
	Resources     json.RawMessage `json:"resources"`
	Online        bool            `json:"online"`
	LastSeenAt    string          `json:"last_seen_at,omitempty"`
	CreatedAt     string          `json:"created_at"`
	CertNotAfter  string          `json:"cert_not_after,omitempty"`
}

func (p *Panel) nodeToView(n store.Node) nodeView {
	v := nodeView{
		ID:            n.ID,
		Name:          n.Name,
		Address:       n.Address,
		PublicAddress: n.PublicAddress,
		ClientHost:    p.clientHost(&n),
		SSHPort:       n.SSHPort,
		SSHUser:       n.SSHUser,
		SSHAuth:       n.SSHAuth,
		HasSSHSecret:  len(n.SSHSecret) > 0,
		Fingerprint:   n.SSHHostFingerprint,
		Roles:         n.Roles,
		Status:        n.Status,
		StatusMessage: n.StatusMessage,
		AgentVersion:  n.AgentVersion,
		Protocol:      n.ProtocolVersion,
		OS:            n.OSName,
		Arch:          n.Arch,
		Kernel:        n.Kernel,
		DockerVersion: n.DockerVersion,
		Resources:     n.Resources,
		Online:        p.hub.online(n.ID),
		CreatedAt:     time.Unix(n.CreatedAt, 0).UTC().Format(time.RFC3339),
	}
	if n.LastSeenAt > 0 {
		v.LastSeenAt = time.Unix(n.LastSeenAt, 0).UTC().Format(time.RFC3339)
	}
	if n.CertNotAfter > 0 {
		v.CertNotAfter = time.Unix(n.CertNotAfter, 0).UTC().Format(time.RFC3339)
	}
	if len(v.Resources) == 0 {
		v.Resources = json.RawMessage(`{}`)
	}
	if v.Roles == nil {
		v.Roles = []string{}
	}
	if v.Online {
		v.Status = store.NodeOnline
	}
	return v
}

func (p *Panel) handleNodesList(w http.ResponseWriter, r *http.Request) {
	nodes, err := p.st.Nodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать узлы")
		return
	}
	out := make([]nodeView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, p.nodeToView(n))
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (p *Panel) handleNodeGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор узла")
		return
	}
	n, err := p.st.Node(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "узел не найден")
		return
	}
	status, logText, _ := p.st.LastInstallLog(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{
		"node":             p.nodeToView(*n),
		"last_install":     status,
		"last_install_log": logText,
	})
}

// probeRequest — параметры подключения из мастера.
type probeRequest struct {
	Address  string `json:"address"`
	SSHPort  int    `json:"ssh_port"`
	SSHUser  string `json:"ssh_user"`
	SSHAuth  string `json:"ssh_auth"`
	SSHPass  string `json:"ssh_password"`
	SSHKey   string `json:"ssh_key"`
	Expected string `json:"host_fingerprint"`
}

func (req probeRequest) target() sshTarget {
	secret := req.SSHPass
	if req.SSHAuth == "key" {
		secret = req.SSHKey
	}
	return sshTarget{
		Address: req.Address,
		Port:    req.SSHPort,
		User:    req.SSHUser,
		Auth:    req.SSHAuth,
		Secret:  []byte(secret),
	}
}

// handleNodeProbe проверяет SSH и выполняет предпроверки без изменений на узле.
func (p *Panel) handleNodeProbe(w http.ResponseWriter, r *http.Request) {
	var req probeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Address == "" || req.SSHUser == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "нужны адрес и пользователь SSH")
		return
	}
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if req.SSHAuth == "" {
		req.SSHAuth = "password"
	}

	client, err := sshConnect(r.Context(), req.target(), req.Expected)
	if err != nil {
		var hk *hostKeyError
		if errors.As(err, &hk) {
			writeJSON(w, http.StatusOK, map[string]any{
				"fingerprint": hk.Fingerprint,
				"key_type":    hk.KeyType,
				"confirmed":   false,
			})
			return
		}
		p.audit(r, "node.probe", req.Address, "fail", err.Error())
		writeErr(w, http.StatusBadGateway, "ssh_failed", "не удалось подключиться по SSH: "+err.Error())
		return
	}
	defer client.Close()

	pc := p.probe(r.Context(), client, req.Address)
	p.audit(r, "node.probe", req.Address, "ok", "")

	writeJSON(w, http.StatusOK, map[string]any{
		"fingerprint": req.Expected,
		"confirmed":   req.Expected != "",
		"report": map[string]any{
			"os":              pc.OSID,
			"os_version":      pc.OSVersion,
			"arch":            pc.Arch,
			"root":            pc.Root,
			"sudo_nopass":     pc.SudoNoPass,
			"docker":          pc.HasDocker,
			"docker_version":  pc.DockerVersion,
			"disk_free_mb":    pc.DiskFreeMB,
			"mem_mb":          pc.MemMB,
			"ip_forward":      pc.IPForward,
			"firewall":        pc.UFW,
			"nft_lines":       pc.NFTLines,
			"iptables_rules":  pc.IPTablesRules,
			"time_sync":       pc.TimeSync,
			"panel_reachable": pc.PanelReachable,
			"panel_addr":      pc.PanelAddr,
		},
		"changes":  pc.Changes,
		"warnings": pc.Warnings,
		"blockers": pc.Blockers,
	})
}

// createNodeRequest — создание узла с установкой агента.
type createNodeRequest struct {
	probeRequest
	Name          string   `json:"name"`
	Roles         []string `json:"roles"`
	KeepSSHSecret bool     `json:"keep_ssh_secret"`
}

func (p *Panel) handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	var req createNodeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		writeErr(w, http.StatusBadRequest, "bad_name", "имя узла: от 1 до 64 символов")
		return
	}
	if req.Expected == "" {
		writeErr(w, http.StatusBadRequest, "fingerprint_required", "подтвердите отпечаток хост-ключа")
		return
	}
	if !store.ValidRoles(req.Roles) {
		writeErr(w, http.StatusBadRequest, "bad_roles", "нужна хотя бы одна роль: entry, exit, relay")
		return
	}

	// Проверяем соединение до создания записи, чтобы не оставлять мусор.
	client, err := sshConnect(r.Context(), req.target(), req.Expected)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "ssh_failed", "SSH: "+err.Error())
		return
	}
	client.Close()

	node, err := p.st.CreateNode(r.Context(), store.NodeInput{
		Name:               req.Name,
		Address:            req.Address,
		SSHPort:            req.SSHPort,
		SSHUser:            req.SSHUser,
		SSHAuth:            req.SSHAuth,
		SSHHostFingerprint: req.Expected,
		Roles:              req.Roles,
	})
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			writeErr(w, http.StatusConflict, "duplicate", "узел с таким именем или адресом уже есть")
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать узел")
		return
	}

	job, err := p.jobs.Start("node.install", node.Name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось создать задачу")
		return
	}
	installID, _ := p.st.StartInstall(r.Context(), node.ID)
	_ = p.st.UpdateNodeStatus(r.Context(), node.ID, store.NodeInstalling, "установка агента")
	p.audit(r, "node.create", node.Name, "ok", req.Address)

	go func() {
		jl := jobLog{runner: p.jobs, id: job.ID}
		ctx := context.Background()
		err := p.installNode(ctx, job.ID, node, req.target(), req.KeepSSHSecret, jl)
		status, msg := "ok", ""
		if err != nil {
			status, msg = "failed", err.Error()
			jl.Printf("Установка прервана: %v", err)
			_ = p.st.UpdateNodeStatus(ctx, node.ID, store.NodeError, err.Error())
		} else {
			jl.Printf("Готово: узел %s подключён", node.Name)
			_ = p.st.UpdateNodeStatus(ctx, node.ID, store.NodeOnline, "")
		}
		_ = p.st.FinishInstall(ctx, installID, status, p.jobs.LogText(job.ID))
		p.jobs.finish(job.ID, status, msg, map[string]any{"node_id": node.ID})
		if err != nil {
			_ = p.st.AddEvent(ctx, "node.install_failed", "error", "Не удалось установить агент", node.Name+": "+err.Error())
		} else {
			_ = p.st.AddEvent(ctx, "node.install_ok", "info", "Агент установлен", node.Name)
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"node": p.nodeToView(*node), "job_id": job.ID})
}

func (p *Panel) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req struct {
		ConfirmName string `json:"confirm_name"`
	}
	_ = decodeJSON(r, &req)
	if req.ConfirmName == "" {
		req.ConfirmName = r.URL.Query().Get("confirm_name")
	}
	node, err := p.st.Node(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "узел не найден")
		return
	}
	if req.ConfirmName != node.Name {
		writeErr(w, http.StatusBadRequest, "confirm_required", "введите имя узла для подтверждения")
		return
	}
	if node.CertSerial != "" {
		_ = p.st.RevokeCert(r.Context(), node.CertSerial, "узел удалён")
	}
	if err := p.st.DeleteNode(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось удалить узел")
		return
	}
	p.audit(r, "node.delete", node.Name, "ok", "")
	_ = p.st.AddEvent(r.Context(), "node.deleted", "warning", "Узел удалён из панели", node.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "note": "агент и VPN-сервисы на сервере не удалены"})
}

// handleNodeUpdate меняет адрес/порт/пользователя SSH после переезда панели.
func (p *Panel) handleNodeUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	var req struct {
		Address       *string `json:"address"`
		PublicAddress *string `json:"public_address"`
		SSHPort       int     `json:"ssh_port"`
		SSHUser       string  `json:"ssh_user"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	node, err := p.st.Node(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "узел не найден")
		return
	}
	address := node.Address
	if req.Address != nil && strings.TrimSpace(*req.Address) != "" {
		address = strings.TrimSpace(*req.Address)
	}
	if req.SSHPort == 0 {
		req.SSHPort = node.SSHPort
	}
	if req.SSHUser == "" {
		req.SSHUser = node.SSHUser
	}
	if err := p.st.UpdateNodeSSH(r.Context(), id, address, req.SSHPort, req.SSHUser); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить узел")
		return
	}
	if req.PublicAddress != nil {
		if err := p.st.SetNodePublicAddress(r.Context(), id, *req.PublicAddress); err != nil {
			writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить адрес для клиентов")
			return
		}
	}
	p.audit(r, "node.update", node.Name, "ok", address)
	updated, _ := p.st.Node(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{"node": p.nodeToView(*updated)})
}

// handleNodeStatus запрашивает свежий статус у агента.
func (p *Panel) handleNodeStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	if !p.hub.online(id) {
		writeErr(w, http.StatusServiceUnavailable, "offline", "агент не подключён")
		return
	}
	res, err := p.hub.call(r.Context(), id, protocol.CmdStatus, nil, 15*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	var data protocol.StatusData
	_ = json.Unmarshal(res.Data, &data)
	writeJSON(w, http.StatusOK, data)
}

// handleNodeLogs отдаёт логи контейнера через агент.
// handleNodeRefresh опрашивает агент и сохраняет свежие данные узла.
// В отличие от GET /api/nodes/{id}/status это не только чтение: ответ агента
// обновляет карточку узла (ОС, версии, ресурсы, время связи).
func (p *Panel) handleNodeRefresh(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор узла")
		return
	}
	n, err := p.st.Node(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "узел не найден")
		return
	}
	if !p.hub.online(id) {
		writeErr(w, http.StatusServiceUnavailable, "offline", "узел не на связи: агент не подключён")
		return
	}
	res, err := p.hub.call(r.Context(), id, protocol.CmdStatus, nil, 15*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "agent_error", "агент не ответил: "+err.Error())
		return
	}
	var data protocol.StatusData
	if err := json.Unmarshal(res.Data, &data); err != nil {
		writeErr(w, http.StatusBadGateway, "agent_error", "некорректный ответ агента")
		return
	}
	raw, err := json.Marshal(data.Resources)
	if err != nil {
		raw = json.RawMessage(`{}`)
	}
	if err := p.st.UpdateNodeHello(r.Context(), id, store.NodeHello{
		AgentVersion:    data.AgentVersion,
		ProtocolVersion: n.ProtocolVersion,
		OSName:          data.OS,
		Arch:            data.Arch,
		Kernel:          data.Kernel,
		DockerVersion:   data.DockerVersion,
		Resources:       raw,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить данные узла")
		return
	}
	if n, err = p.st.Node(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать узел")
		return
	}
	p.audit(r, "node.refresh", n.Name, "ok", "")
	writeJSON(w, http.StatusOK, map[string]any{
		"node":       p.nodeToView(*n),
		"checked_at": time.Now().Unix(),
	})
}

func (p *Panel) handleNodeLogs(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	container := r.URL.Query().Get("container")
	lines := queryInt(r, "lines", 200)
	if container == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "укажите контейнер")
		return
	}
	res, err := p.hub.call(r.Context(), id, protocol.CmdLogs,
		protocol.LogsArgs{Container: container, Lines: lines}, 20*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "agent_error", err.Error())
		return
	}
	var data protocol.LogsData
	_ = json.Unmarshal(res.Data, &data)
	p.audit(r, "node.logs", container, "ok", fmt.Sprintf("node=%d", id))
	writeJSON(w, http.StatusOK, data)
}

// handleJob возвращает состояние фоновой задачи.
func (p *Panel) handleJob(w http.ResponseWriter, r *http.Request) {
	snap, ok := p.jobs.Snapshot(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "задача не найдена")
		return
	}
	writeJSON(w, http.StatusOK, snap)
}
