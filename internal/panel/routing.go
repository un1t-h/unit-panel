package panel

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpnpanel/internal/routing"
	"vpnpanel/internal/store"
)

// routingDocJSON — секция маршрутизации в документе ревизии.
type routingDocJSON struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode"`
	FailMode  string `json:"fail_mode"`
	DNSListen string `json:"dns_listen"`
	VPNSubnet string `json:"vpn_subnet"`
	// Exits — по одному выходу на включённое звено активной цепочки.
	Exits []routingExitJSON `json:"exits"`
	// Assignments — закрепление клиентов за выходами.
	Assignments []routingAssignmentJSON `json:"assignments"`
	DefaultMark int                     `json:"default_mark"`

	TTContainer  string                 `json:"tt_container"`
	TTIface      string                 `json:"tt_iface"`
	TTTable      int                    `json:"tt_table"`
	Mark         int                    `json:"mark"`
	EndpointAddr string                 `json:"endpoint_addr"`
	TLDs         []string               `json:"tld_direct"`
	Lists        []store.ListSourceMeta `json:"lists"`
	Rules        []ruleJSON             `json:"rules"`
	// LocalPorts — порты панели на этом узле: их ответы не должны уходить в туннель,
	// иначе внешние соединения к панели ломаются (асимметричная маршрутизация).
	LocalPorts []string `json:"local_ports"`
	// AWGPort — UDP-порт AmneziaWG. Ответы клиентам обязаны идти напрямую,
	// иначе handshake приходит к клиенту с чужого адреса и он его отбрасывает.
	AWGPort int `json:"awg_port"`
}

// routingExitJSON — выход в секции маршрутизации.
type routingExitJSON struct {
	LinkID       int64  `json:"link_id"`
	Name         string `json:"name"`
	Container    string `json:"container"`
	Network      string `json:"network"`
	NetworkIP    string `json:"network_ip"`
	Table        int    `json:"table"`
	Mark         int    `json:"mark"`
	EndpointAddr string `json:"endpoint_addr"`
}

// routingAssignmentJSON — клиентский адрес и метка его выхода.
type routingAssignmentJSON struct {
	IP   string `json:"ip"`
	Mark int    `json:"mark"`
}

type ruleJSON struct {
	Action string `json:"action"`
	Kind   string `json:"kind"`
	Value  string `json:"value"`
}

// buildRoutingDoc собирает секцию маршрутизации для узла.
func (p *Panel) buildRoutingDoc(ctx context.Context, node *store.Node) (*routingDocJSON, error) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return nil, err
	}
	chain := p.activeChainFor(ctx, node.ID, chains)
	if chain == nil {
		return &routingDocJSON{Enabled: false}, nil
	}

	vpnSubnet := ""
	dnsListen := ""
	if svc, err := p.st.NodeService(ctx, node.ID, awgServiceName); err == nil && svc.Subnet != "" {
		vpnSubnet = svc.Subnet
		base := strings.Split(svc.Subnet, "/")[0]
		parts := strings.Split(base, ".")
		if len(parts) == 4 {
			dnsListen = strings.Join(parts[:3], ".") + ".1:53"
		}
	}

	exits := make([]routingExitJSON, 0, len(chain.LinkIDs))
	markByLink := make(map[int64]int, len(chain.LinkIDs))
	for _, linkID := range chain.LinkIDs {
		link, err := p.st.Link(ctx, linkID)
		if err != nil {
			continue
		}
		exit, err := p.st.Node(ctx, link.ExitNodeID)
		if err != nil {
			continue
		}
		if _, err := exitSubnet(link.ID); err != nil {
			return nil, err
		}
		mark := exitMark(link.ID)
		markByLink[link.ID] = mark
		exits = append(exits, routingExitJSON{
			LinkID:       link.ID,
			Name:         link.Name,
			Container:    exitContainer(link.ID),
			Network:      exitNetwork(link.ID),
			NetworkIP:    exitNetworkIP(link.ID),
			Table:        exitTable(link.ID),
			Mark:         mark,
			EndpointAddr: net.JoinHostPort(exit.Address, strconv.Itoa(link.Port)),
		})
	}
	if len(exits) == 0 {
		return &routingDocJSON{Enabled: false}, nil
	}

	// Закрепления клиентов: только профили этого входного узла и только
	// выходы, входящие в активную цепочку. Остальные пойдут на default.
	assignments := []routingAssignmentJSON{}
	profiles, err := p.st.ActiveProfilesByNode(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	clientExits, err := p.st.ClientExits(ctx)
	if err != nil {
		return nil, err
	}
	byProfile := make(map[int64]store.ClientExit, len(clientExits))
	for _, ce := range clientExits {
		byProfile[ce.ProfileID] = ce
	}
	for _, prof := range profiles {
		ce, ok := byProfile[prof.ID]
		if !ok {
			continue
		}
		mark, ok := markByLink[ce.LinkID]
		if !ok {
			continue
		}
		assignments = append(assignments, routingAssignmentJSON{IP: prof.Address, Mark: mark})
	}

	lists, err := p.st.EnabledListMeta(ctx)
	if err != nil {
		return nil, err
	}
	rules, err := p.st.Rules(ctx, chain.ID)
	if err != nil {
		return nil, err
	}
	ruleOut := make([]ruleJSON, 0, len(rules))
	for _, r := range rules {
		ruleOut = append(ruleOut, ruleJSON{Action: r.Action, Kind: r.Kind, Value: r.Value})
	}

	return &routingDocJSON{
		Enabled:      true,
		Mode:         chain.Mode,
		FailMode:     chain.OnFailure,
		DNSListen:    dnsListen,
		VPNSubnet:    vpnSubnet,
		Exits:        exits,
		Assignments:  assignments,
		DefaultMark:  exits[0].Mark,
		TTContainer:  exits[0].Container,
		TTIface:      "tt0",
		TTTable:      exits[0].Table,
		Mark:         exits[0].Mark,
		EndpointAddr: exits[0].EndpointAddr,
		LocalPorts:   p.localServePorts(),
		AWGPort:      p.awgServicePort(ctx, node.ID),
		TLDs:         []string{".ru", ".рф", ".su"},
		Lists:        lists,
		Rules:        ruleOut,
	}, nil
}

// awgServicePort возвращает порт AmneziaWG на узле (0 — сервиса нет).
func (p *Panel) awgServicePort(ctx context.Context, nodeID int64) int {
	svc, err := p.st.NodeService(ctx, nodeID, awgServiceName)
	if err != nil {
		return 0
	}
	return svc.Port
}

// localServePorts возвращает порты, которые слушает сама панель на этом узле.
func (p *Panel) localServePorts() []string {
	out := make([]string, 0, 2)
	for _, addr := range []string{p.cfg.Listen, p.cfg.AgentListen} {
		if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
			out = append(out, port)
		}
	}
	return out
}

// activeChainFor выбирает цепочку входного узла: после переключения на резерв —
// резервную, иначе основную (с настроенным резервом), иначе первую.
func (p *Panel) activeChainFor(ctx context.Context, nodeID int64, chains []store.Chain) *store.Chain {
	activeID, _ := p.st.ActiveChain(ctx, nodeID)
	var first, primary *store.Chain
	for i := range chains {
		c := &chains[i]
		if c.EntryNodeID != nodeID {
			continue
		}
		if activeID != 0 && c.ID == activeID {
			return c
		}
		if first == nil {
			first = c
		}
		if primary == nil && c.BackupChainID.Valid {
			primary = c
		}
	}
	if primary != nil {
		return primary
	}
	return first
}

// buildEngineFromDB собирает движок решений для пробника.
func (p *Panel) buildEngineFromDB(ctx context.Context, chain *store.Chain) (*routing.Engine, error) {
	mode := store.ModeBlockedOnly
	if chain != nil {
		mode = chain.Mode
	}
	engine := routing.NewEngine(mode)
	engine.TLDs = []string{".ru", ".рф", ".su"}

	sources, err := p.st.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		packed, _, err := p.st.ListContent(ctx, src.Key)
		if err != nil || len(packed) == 0 {
			continue
		}
		raw, err := decompress(packed)
		if err != nil {
			continue
		}
		items := strings.Split(string(raw), "\n")
		switch {
		case src.Kind == store.KindDomain && src.Target == store.ActionDirect:
			engine.DirectDomains.AddAll(items)
		case src.Kind == store.KindDomain && src.Target == store.ActionProxy:
			engine.ProxyDomains.AddAll(items)
		case src.Kind == store.KindCIDR && src.Target == store.ActionDirect:
			for _, v := range items {
				engine.DirectRanges.AddCIDR(v)
			}
		case src.Kind == store.KindCIDR && src.Target == store.ActionProxy:
			for _, v := range items {
				engine.ProxyRanges.AddCIDR(v)
			}
		}
	}
	engine.DirectRanges.Build()
	engine.ProxyRanges.Build()

	chainID := int64(0)
	if chain != nil {
		chainID = chain.ID
	}
	rules, err := p.st.Rules(ctx, chainID)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		value := strings.TrimPrefix(r.Value, ".")
		switch {
		case r.Kind == store.KindDomain && r.Action == store.ActionDirect:
			engine.ManualDirectDomains.Add(value)
		case r.Kind == store.KindDomain && r.Action == store.ActionProxy:
			engine.ManualProxyDomains.Add(value)
		case r.Kind == store.KindCIDR && r.Action == store.ActionDirect:
			engine.ManualDirectRanges.AddCIDR(value)
		case r.Kind == store.KindCIDR && r.Action == store.ActionProxy:
			engine.ManualProxyRanges.AddCIDR(value)
		}
	}
	engine.ManualDirectRanges.Build()
	engine.ManualProxyRanges.Build()
	return engine, nil
}

// handleRoutingState отдаёт состояние маршрутизации для интерфейса.
func (p *Panel) handleRoutingState(w http.ResponseWriter, r *http.Request) {
	chains, err := p.st.Chains(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать цепочки")
		return
	}
	sources, err := p.st.ListSources(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать списки")
		return
	}
	rules, err := p.st.Rules(r.Context(), 0)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось прочитать правила")
		return
	}
	listOut := make([]map[string]any, 0, len(sources))
	for _, s := range sources {
		listOut = append(listOut, map[string]any{
			"key":        s.Key,
			"name":       s.Name,
			"url":        s.URL,
			"kind":       s.Kind,
			"target":     s.Target,
			"enabled":    s.Enabled,
			"license":    s.License,
			"entries":    s.Entries,
			"error":      s.Error,
			"sha256":     s.SHA256,
			"updated_at": unixToRFC(s.UpdatedAt),
		})
	}
	ruleOut := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		ruleOut = append(ruleOut, map[string]any{
			"id":     rule.ID,
			"action": rule.Action,
			"kind":   rule.Kind,
			"value":  rule.Value,
			"note":   rule.Note,
		})
	}
	chainOut := make([]map[string]any, 0, len(chains))
	for _, c := range chains {
		chainOut = append(chainOut, map[string]any{
			"id": c.ID, "name": c.Name, "mode": c.Mode, "on_failure": c.OnFailure,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"chains": chainOut,
		"lists":  listOut,
		"rules":  ruleOut,
	})
}

// handleRuleCreate добавляет ручное правило.
func (p *Panel) handleRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Kind    string `json:"kind"`
		Value   string `json:"value"`
		Note    string `json:"note"`
		ChainID int64  `json:"chain_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	if req.Action != store.ActionDirect && req.Action != store.ActionProxy {
		writeErr(w, http.StatusBadRequest, "bad_action", "действие: direct или proxy")
		return
	}
	if req.Kind != store.KindDomain && req.Kind != store.KindCIDR {
		writeErr(w, http.StatusBadRequest, "bad_kind", "вид: domain или cidr")
		return
	}
	value := strings.TrimSpace(req.Value)
	if value == "" {
		writeErr(w, http.StatusBadRequest, "bad_value", "нужно значение")
		return
	}
	if req.Kind == store.KindDomain {
		value = strings.TrimPrefix(strings.ToLower(value), ".")
	} else if _, _, err := net.ParseCIDR(value); err != nil && net.ParseIP(value) == nil {
		writeErr(w, http.StatusBadRequest, "bad_cidr", "некорректная подсеть или адрес")
		return
	}
	rule := store.Rule{Action: req.Action, Kind: req.Kind, Value: value, Note: req.Note}
	if req.ChainID > 0 {
		rule.ChainID.Valid = true
		rule.ChainID.Int64 = req.ChainID
	}
	created, err := p.st.CreateRule(r.Context(), rule)
	if err != nil {
		writeErr(w, http.StatusConflict, "duplicate", "такое правило уже есть")
		return
	}
	p.audit(r, "routing.rule_add", value, "ok", req.Action)
	p.reapplyEntryNodes(r.Context())
	writeJSON(w, http.StatusCreated, map[string]any{"id": created.ID})
}

// handleRuleDelete удаляет правило.
func (p *Panel) handleRuleDelete(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_id", "некорректный идентификатор")
		return
	}
	if err := p.st.DeleteRule(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось удалить правило")
		return
	}
	p.audit(r, "routing.rule_delete", strconv.FormatInt(id, 10), "ok", "")
	p.reapplyEntryNodes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleListToggle включает или выключает список в маршрутизации.
func (p *Panel) handleListToggle(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" {
		writeErr(w, http.StatusBadRequest, "bad_key", "не указан список")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "нужно поле enabled")
		return
	}
	if err := p.st.SetListEnabled(r.Context(), key, *req.Enabled); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить список")
		return
	}
	p.audit(r, "routing.list_toggle", key, "ok", map[bool]string{true: "включён", false: "выключен"}[*req.Enabled])
	p.reapplyEntryNodes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "enabled": *req.Enabled})
}

// handleListsRefresh запускает обновление списков в фоне.
func (p *Panel) handleListsRefresh(w http.ResponseWriter, r *http.Request) {
	go p.RefreshLists(context.Background())
	p.audit(r, "routing.lists_refresh", "", "ok", "")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

// handleRoutingPlan — пробник «куда пойдёт этот домен или IP» (ТЗ §10.5).
func (p *Panel) handleRoutingPlan(w http.ResponseWriter, r *http.Request) {
	query := strings.TrimSpace(r.URL.Query().Get("query"))
	if query == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "укажите domain или ip")
		return
	}
	chains, _ := p.st.Chains(r.Context())
	var chain *store.Chain
	if len(chains) > 0 {
		chain = &chains[0]
	}
	engine, err := p.buildEngineFromDB(r.Context(), chain)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось построить правила")
		return
	}

	if ip := net.ParseIP(query); ip != nil {
		action := engine.DecideIP(ip)
		writeJSON(w, http.StatusOK, map[string]any{
			"query":  query,
			"kind":   "ip",
			"action": action,
			"reason": explainIP(engine, ip),
		})
		return
	}
	action := engine.DecideDomain(query)
	writeJSON(w, http.StatusOK, map[string]any{
		"query":  query,
		"kind":   "domain",
		"action": action,
		"reason": explainDomain(engine, query),
	})
}

func explainDomain(e *routing.Engine, domain string) string {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if e.ManualProxyDomains.Has(d) {
		return "ручное правило «через цепочку»"
	}
	if e.ManualDirectDomains.Has(d) {
		return "ручное правило «напрямую»"
	}
	if e.ProxyDomains.Has(d) {
		return "список заблокированных доменов"
	}
	if e.DirectDomains.Has(d) {
		return "список доменов «напрямую»"
	}
	if e.MatchTLD(d) {
		return "национальная зона (.ru/.рф/.su)"
	}
	if e.Mode == routing.ModeRUDirect {
		return "режим «Россия напрямую»: всё остальное идёт через цепочку"
	}
	return "режим «только заблокированное»: всё остальное идёт напрямую"
}

func explainIP(e *routing.Engine, ip net.IP) string {
	if e.ManualProxyRanges.Contains(ip) {
		return "ручное правило «через цепочку»"
	}
	if e.ManualDirectRanges.Contains(ip) {
		return "ручное правило «напрямую»"
	}
	if e.ProxyRanges.Contains(ip) {
		return "список заблокированных подсетей"
	}
	if e.DirectRanges.Contains(ip) {
		return "список подсетей «напрямую»"
	}
	if e.Mode == routing.ModeRUDirect {
		return "режим «Россия напрямую»: адрес не из РФ"
	}
	return "режим «только заблокированное»: адрес не в списках"
}

// reapplyEntryNodeAsync применяет новую цепочку в фоне: HTTP-запрос не должен
// ждать до 120 секунд, пока агент пересобирает конфигурацию.
func (p *Panel) reapplyEntryNodeAsync(entryID int64, reason string) {
	if entryID <= 0 || !p.hub.online(entryID) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := p.ApplyNode(ctx, entryID); err != nil {
			p.log.Warn("не удалось применить цепочку", "node", entryID, "reason", reason, "error", err)
		}
	}()
}

// reapplyEntryNodes пересобирает ревизии входных узлов (после смены правил).
func (p *Panel) reapplyEntryNodes(ctx context.Context) {
	chains, err := p.st.Chains(ctx)
	if err != nil {
		return
	}
	seen := map[int64]bool{}
	for _, c := range chains {
		if seen[c.EntryNodeID] || !p.hub.online(c.EntryNodeID) {
			continue
		}
		seen[c.EntryNodeID] = true
		if _, err := p.ApplyNode(ctx, c.EntryNodeID); err != nil {
			p.log.Warn("узел не обновился после смены правил", "node", c.EntryNodeID, "error", err)
		}
	}
}

func unixToRFC(v int64) string {
	if v == 0 {
		return ""
	}
	return time.Unix(v, 0).UTC().Format(time.RFC3339)
}
