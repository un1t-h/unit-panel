package panel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"vpnpanel/internal/ca"
	"vpnpanel/internal/protocol"
	"vpnpanel/internal/secret"
)

// wsReadLimit — максимальный размер одного сообщения агента. Apply-документ
// с конфигами AWG/TT заметно больше дефолтных 32 КБ.
const wsReadLimit = 8 << 20

// agentConn — активное соединение агента.
type agentConn struct {
	nodeID      int64
	ws          *websocket.Conn
	hello       protocol.Hello
	connectedAt time.Time

	writeMu sync.Mutex
	mu      sync.Mutex
	pending map[string]chan protocol.Result
}

func (c *agentConn) send(ctx context.Context, env protocol.Envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return c.ws.Write(wctx, websocket.MessageText, data)
}

// hub — реестр подключённых агентов.
type hub struct {
	mu    sync.RWMutex
	conns map[int64]*agentConn
	panel *Panel
}

func newHub(p *Panel) *hub {
	return &hub{conns: map[int64]*agentConn{}, panel: p}
}

func (h *hub) add(c *agentConn) {
	h.mu.Lock()
	if old, ok := h.conns[c.nodeID]; ok && old != c {
		_ = old.ws.Close(websocket.StatusPolicyViolation, "новое соединение")
	}
	h.conns[c.nodeID] = c
	h.mu.Unlock()
}

func (h *hub) remove(nodeID int64, c *agentConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.conns[nodeID]; ok && cur == c {
		delete(h.conns, nodeID)
	}
}

func (h *hub) get(nodeID int64) *agentConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[nodeID]
}

// online сообщает, есть ли живое соединение с узлом.
func (h *hub) online(nodeID int64) bool { return h.get(nodeID) != nil }

// call отправляет команду и ждёт ответ.
func (h *hub) call(ctx context.Context, nodeID int64, name string, args any, timeout time.Duration) (protocol.Result, error) {
	c := h.get(nodeID)
	if c == nil {
		return protocol.Result{}, errors.New("агент узла не подключён")
	}
	id, err := secret.Token(12)
	if err != nil {
		return protocol.Result{}, err
	}
	payload, err := json.Marshal(protocol.Command{Name: name, Args: mustJSON(args)})
	if err != nil {
		return protocol.Result{}, err
	}
	ch := make(chan protocol.Result, 1)
	c.mu.Lock()
	if c.pending == nil {
		c.pending = map[string]chan protocol.Result{}
	}
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	if err := c.send(ctx, protocol.Envelope{Type: protocol.TypeCommand, ID: id, Payload: payload}); err != nil {
		return protocol.Result{}, err
	}
	select {
	case res := <-ch:
		if !res.OK {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-time.After(timeout):
		return protocol.Result{}, errors.New("агент не ответил вовремя")
	case <-ctx.Done():
		return protocol.Result{}, ctx.Err()
	}
}

func mustJSON(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return raw
}

// ACP — конфигурация слушателя агентов.
type agentConfig struct {
	listen string
	cert   tls.Certificate
}

// ensureAgentTLS готовит сертификат mTLS-слушателя с IP текущих интерфейсов.
func (p *Panel) ensureAgentTLS() (tls.Certificate, error) {
	ips := localIPs()
	dns := []string{"localhost"}
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
			return
		}
		dns = append(dns, h)
	}
	// В режиме bridge контейнер не видит адрес хоста — добавляем адрес публикации.
	for _, h := range p.cfg.TLSHosts {
		addHost(h)
	}
	// Внешний адрес (проброс порта или DDNS) тоже должен попасть в сертификат,
	// иначе агент снаружи не проверит TLS.
	if h, _, err := net.SplitHostPort(p.cfg.PublicAddr); err == nil {
		addHost(h)
	} else {
		addHost(p.cfg.PublicAddr)
	}
	ips = dedupIPList(ips)
	dns = dedupStrings(dns)
	fingerprint := strings.Join(ipStrings(ips), ",") + "|" + strings.Join(dns, ",")

	p.mu.Lock()
	if p.agentCert != nil && p.agentCertSANs == fingerprint {
		cert := p.agentCert.Leaf
		p.mu.Unlock()
		if cert != nil && time.Until(cert.NotAfter) > 7*24*time.Hour {
			return *p.agentCert, nil
		}
		p.mu.Lock()
	}
	p.mu.Unlock()

	leaf, err := p.ca.IssueServer("vpnpanel-agent", ips, dns, 365*24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(leaf.PEM, leaf.KeyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if cert.Leaf == nil {
		if parsed, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = parsed
		}
	}
	p.mu.Lock()
	p.agentCert = &cert
	p.agentCertSANs = fingerprint
	p.mu.Unlock()
	p.log.Info("выпущен сертификат слушателя агентов", "ips", fingerprint, "not_after", leaf.NotAfter)
	return cert, nil
}

// startAgentServer поднимает mTLS-слушатель для агентов.
func (p *Panel) startAgentServer(ctx context.Context) error {
	listen := p.agentListen
	if listen == "" {
		listen = "0.0.0.0:8444"
	}
	cert, err := p.ensureAgentTLS()
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.ca.Certificate())

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			leaf := cs.PeerCertificates[0]
			serial := ca.SerialHex(leaf.SerialNumber)
			if revoked, err := p.st.IsCertRevoked(context.Background(), serial); err == nil && revoked {
				return fmt.Errorf("сертификат отозван")
			}
			return nil
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/agent/register", p.handleAgentRegister)
	mux.HandleFunc("POST /api/agent/renew", p.handleAgentRenew)
	mux.HandleFunc("GET /api/agent/connect", p.handleAgentConnect)
	mux.HandleFunc("GET /api/agent/lists/{key}", p.handleAgentList)

	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          newStdLogger(p.log),
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("слушатель агентов %s: %w", listen, err)
	}
	p.log.Info("слушатель агентов запущен", "addr", ln.Addr().String())

	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Error("слушатель агентов остановлен", "error", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	return nil
}

// handleAgentRegister регистрирует агента по одноразовому токену.
func (p *Panel) handleAgentRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token           string `json:"token"`
		CSR             string `json:"csr"`
		Hostname        string `json:"hostname"`
		OS              string `json:"os"`
		Arch            string `json:"arch"`
		Kernel          string `json:"kernel"`
		AgentVersion    string `json:"agent_version"`
		ProtocolVersion int    `json:"protocol_version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос регистрации")
		return
	}
	nodeID, err := p.st.ConsumeNodeToken(r.Context(), secret.HashToken(req.Token))
	if err != nil {
		switch {
		case errors.Is(err, errNotFound):
			writeErr(w, http.StatusForbidden, "invalid_token", "токен регистрации неизвестен")
		case errors.Is(err, storeTokenUsed):
			writeErr(w, http.StatusConflict, "token_used", "токен уже использован")
		case errors.Is(err, storeTokenExpired):
			writeErr(w, http.StatusForbidden, "token_expired", "срок действия токена истёк")
		default:
			writeErr(w, http.StatusInternalServerError, "internal", "ошибка проверки токена")
		}
		return
	}

	leaf, err := p.ca.IssueClientFromCSR([]byte(req.CSR), nodeID, 365*24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_csr", err.Error())
		return
	}
	if err := p.st.SetNodeCert(r.Context(), nodeID, leaf.Serial, leaf.NotAfter.Unix()); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "не удалось сохранить сертификат")
		return
	}
	_ = p.st.UpdateNodeStatus(r.Context(), nodeID, "installed", "сертификат выдан, ожидание подключения")
	p.log.Info("агент зарегистрирован", "node_id", nodeID, "hostname", req.Hostname)

	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":   nodeID,
		"cert_pem":  string(leaf.PEM),
		"ca_pem":    string(p.ca.PEM()),
		"not_after": leaf.NotAfter.Unix(),
	})
}

// handleAgentRenew перевыпускает сертификат по действующему mTLS.
func (p *Panel) handleAgentRenew(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeErr(w, http.StatusUnauthorized, "no_client_cert", "нужен клиентский сертификат")
		return
	}
	nodeID, ok := p.nodeIDFromCert(r.TLS.PeerCertificates[0])
	if !ok {
		writeErr(w, http.StatusForbidden, "unknown_node", "сертификат не принадлежит узлу")
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "некорректный запрос")
		return
	}
	leaf, err := p.ca.IssueClientFromCSR([]byte(req.CSR), nodeID, 365*24*time.Hour)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_csr", err.Error())
		return
	}
	_ = p.st.SetNodeCert(r.Context(), nodeID, leaf.Serial, leaf.NotAfter.Unix())
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":   nodeID,
		"cert_pem":  string(leaf.PEM),
		"not_after": leaf.NotAfter.Unix(),
	})
}

// nodeIDFromCert определяет узел по CN сертификата вида node:<id>.
func (p *Panel) nodeIDFromCert(cert *x509.Certificate) (int64, bool) {
	var id int64
	if _, err := fmt.Sscanf(strings.TrimSpace(cert.Subject.CommonName), "node:%d", &id); err != nil || id <= 0 {
		return 0, false
	}
	node, err := p.st.Node(context.Background(), id)
	if err != nil {
		return 0, false
	}
	if node.CertSerial != "" && node.CertSerial != ca.SerialHex(cert.SerialNumber) {
		return 0, false
	}
	return id, true
}

// handleAgentConnect принимает WebSocket агента (только по mTLS).
func (p *Panel) handleAgentConnect(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		writeErr(w, http.StatusUnauthorized, "no_client_cert", "нужен клиентский сертификат")
		return
	}
	nodeID, ok := p.nodeIDFromCert(r.TLS.PeerCertificates[0])
	if !ok {
		writeErr(w, http.StatusForbidden, "unknown_node", "сертификат не принадлежит узлу")
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		p.log.Warn("websocket агента не принят", "error", err, "node_id", nodeID)
		return
	}
	// Apply-документ содержит AWG/TT-конфиги; дефолтные 32 КБ рвут соединение
	// уже при ~150–200 профилях на узле.
	ws.SetReadLimit(wsReadLimit)

	conn := &agentConn{nodeID: nodeID, ws: ws, connectedAt: time.Now(), pending: map[string]chan protocol.Result{}}
	p.hub.add(conn)
	p.onAgentConnected(r, nodeID)
	defer func() {
		p.hub.remove(nodeID, conn)
		p.onAgentDisconnected(nodeID)
		_ = ws.Close(websocket.StatusNormalClosure, "bye")
	}()

	for {
		_, data, err := ws.Read(r.Context())
		if err != nil {
			return
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		p.handleAgentMessage(r, conn, env)
	}
}

func (p *Panel) handleAgentMessage(r *http.Request, c *agentConn, env protocol.Envelope) {
	ctx := r.Context()
	switch env.Type {
	case protocol.TypeHello:
		var hello protocol.Hello
		if err := json.Unmarshal(env.Payload, &hello); err != nil {
			return
		}
		c.hello = hello
		res, _ := json.Marshal(hello.Resources)
		_ = p.st.UpdateNodeHello(ctx, c.nodeID, storeHello(hello, res))
		p.log.Info("агент подключён", "node_id", c.nodeID, "hostname", hello.Hostname,
			"agent", hello.AgentVersion, "protocol", hello.ProtocolVersion)
	case protocol.TypeHeartbeat:
		var hb protocol.Heartbeat
		if err := json.Unmarshal(env.Payload, &hb); err != nil {
			return
		}
		_ = p.st.TouchNode(ctx, c.nodeID)
		_ = p.st.AddNodeMetric(ctx, c.nodeID, storeMetric(hb.Resources))
		p.recordNodeTraffic(ctx, c.nodeID, hb.Resources)
	case protocol.TypeResult:
		var res protocol.Result
		if err := json.Unmarshal(env.Payload, &res); err != nil {
			return
		}
		c.mu.Lock()
		ch := c.pending[env.ID]
		c.mu.Unlock()
		if ch != nil {
			select {
			case ch <- res:
			default:
			}
		}
	case protocol.TypeEvent:
		var ev protocol.Event
		if err := json.Unmarshal(env.Payload, &ev); err != nil {
			return
		}
		_ = p.st.AddEvent(ctx, ev.Type, ev.Severity, ev.Message, ev.Details)
	}
}

func (p *Panel) onAgentConnected(r *http.Request, nodeID int64) {
	ctx := r.Context()
	_ = p.st.UpdateNodeStatus(ctx, nodeID, "online", "")
	_ = p.st.AddEvent(ctx, "node.online", "info", "Узел подключился", fmt.Sprintf("node_id=%d", nodeID))
	// После перезагрузки узла контейнеры поднимаются раньше агента: маршрутизацию
	// (правила nftables и исключения портов панели) нужно применить заново.
	p.applyMu.Lock()
	last := p.appliedAt[nodeID]
	p.appliedAt[nodeID] = time.Now()
	p.applyMu.Unlock()
	// Не чаще раза в 5 минут: переподключения узла не должны плодить ревизии.
	if time.Since(last) < 5*time.Minute {
		return
	}
	go func() {
		applyCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, err := p.ApplyNode(applyCtx, nodeID); err != nil {
			p.log.Warn("узел не применил конфигурацию при подключении", "node", nodeID, "error", err)
		}
	}()
}

func (p *Panel) onAgentDisconnected(nodeID int64) {
	ctx := context.Background()
	_ = p.st.UpdateNodeStatus(ctx, nodeID, "offline", "агент отключился")
	_ = p.st.AddEvent(ctx, "node.offline", "warning", "Узел отключился", fmt.Sprintf("node_id=%d", nodeID))
}

// dedupIPList убирает повторяющиеся адреса, сохраняя порядок.
func dedupIPList(in []net.IP) []net.IP {
	seen := map[string]bool{}
	out := in[:0]
	for _, ip := range in {
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ip)
	}
	return out
}

// dedupStrings убирает повторяющиеся имена, сохраняя порядок.
func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// localIPs перечисляет адреса интерфейсов без loopback-дублей.
func localIPs() []net.IP {
	var out []net.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				out = append(out, ipnet.IP)
			}
		}
	}
	out = append(out, net.IPv4(127, 0, 0, 1))
	return out
}

func ipStrings(ips []net.IP) []string {
	seen := map[string]bool{}
	var out []string
	for _, ip := range ips {
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
