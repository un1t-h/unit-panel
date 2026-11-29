package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"vpnpanel/internal/version"
)

const (
	certFile   = "agent.crt"
	keyFile    = "agent.key"
	nodeIDFile = "node_id"
)

type registerRequest struct {
	Token           string `json:"token,omitempty"`
	CSR             string `json:"csr"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Kernel          string `json:"kernel"`
	AgentVersion    string `json:"agent_version"`
	ProtocolVersion int    `json:"protocol_version"`
}

type registerResponse struct {
	NodeID   int64  `json:"node_id"`
	CertPEM  string `json:"cert_pem"`
	CA       string `json:"ca_pem,omitempty"`
	NotAfter int64  `json:"not_after"`
	Error    string `json:"error,omitempty"`
}

// ensureIdentity возвращает идентификатор узла, регистрируя агента при необходимости.
func (a *Agent) ensureIdentity(ctx context.Context) (int64, error) {
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return 0, err
	}
	leaf, err := tls.LoadX509KeyPair(a.certPath(), a.keyPath())
	if err == nil && len(leaf.Certificate) > 0 {
		cert, perr := x509.ParseCertificate(leaf.Certificate[0])
		id, ierr := a.readNodeID()
		if perr == nil && ierr == nil {
			if time.Until(cert.NotAfter) > 30*24*time.Hour {
				return id, nil
			}
			a.log.Info("сертификат агента скоро истечёт, перевыпускаю", "not_after", cert.NotAfter)
			if newID, rerr := a.renew(ctx); rerr == nil {
				return newID, nil
			} else {
				a.log.Warn("перевыпуск сертификата не удался", "error", rerr)
			}
			return id, nil
		}
	}
	return a.register(ctx)
}

func (a *Agent) certPath() string { return filepath.Join(a.cfg.StateDir, certFile) }
func (a *Agent) keyPath() string  { return filepath.Join(a.cfg.StateDir, keyFile) }

func (a *Agent) readNodeID() (int64, error) {
	raw, err := os.ReadFile(filepath.Join(a.cfg.StateDir, nodeIDFile))
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
}

func (a *Agent) writeIdentity(id int64, certPEM []byte, keyPEM []byte) error {
	if err := os.WriteFile(a.keyPath(), keyPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(a.certPath(), certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(a.cfg.StateDir, nodeIDFile), []byte(strconv.FormatInt(id, 10)), 0o600)
}

// register создаёт ключ, отправляет CSR с одноразовым токеном и сохраняет сертификат.
func (a *Agent) register(ctx context.Context) (int64, error) {
	if a.cfg.Token == "" {
		return 0, errors.New("нет токена регистрации: узел не установлен через панель")
	}
	key, keyPEM, err := a.loadOrCreateKey()
	if err != nil {
		return 0, err
	}
	csrPEM, err := newCSR(key)
	if err != nil {
		return 0, err
	}
	req := registerRequest{
		Token:           a.cfg.Token,
		CSR:             string(csrPEM),
		Hostname:        hostname(),
		OS:              osName(),
		Arch:            archName(),
		Kernel:          kernelVersion(),
		AgentVersion:    version.Version,
		ProtocolVersion: version.ProtocolVersion,
	}
	var resp registerResponse
	if err := a.postJSON(ctx, a.baseURL()+"/api/agent/register", req, &resp, nil); err != nil {
		return 0, err
	}
	if resp.NodeID == 0 || resp.CertPEM == "" {
		return 0, errors.New("панель не выдала сертификат")
	}
	if err := a.writeIdentity(resp.NodeID, []byte(resp.CertPEM), keyPEM); err != nil {
		return 0, err
	}
	if resp.CA != "" {
		_ = os.WriteFile(filepath.Join(a.cfg.StateDir, "ca.pem"), []byte(resp.CA), 0o644)
	}
	// Токен больше не нужен.
	a.cfg.Token = ""
	a.log.Info("агент зарегистрирован", "node_id", resp.NodeID)
	return resp.NodeID, nil
}

// renew перевыпускает сертификат по существующему mTLS-соединению.
func (a *Agent) renew(ctx context.Context) (int64, error) {
	key, _, err := a.loadOrCreateKey()
	if err != nil {
		return 0, err
	}
	csrPEM, err := newCSR(key)
	if err != nil {
		return 0, err
	}
	req := registerRequest{
		CSR:             string(csrPEM),
		Hostname:        hostname(),
		OS:              osName(),
		Arch:            archName(),
		Kernel:          kernelVersion(),
		AgentVersion:    version.Version,
		ProtocolVersion: version.ProtocolVersion,
	}
	client, err := a.httpClient()
	if err != nil {
		return 0, err
	}
	var resp registerResponse
	if err := postJSONWith(ctx, client, a.baseURL()+"/api/agent/renew", req, &resp); err != nil {
		return 0, err
	}
	if resp.CertPEM == "" {
		return 0, errors.New("панель не выдала сертификат")
	}
	// Ключ остаётся прежним: CSR подписан тем же ключом, перезаписываем только сертификат.
	if err := os.WriteFile(a.certPath(), []byte(resp.CertPEM), 0o644); err != nil {
		return 0, err
	}
	return resp.NodeID, nil
}

func newCSR(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: hostname()},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// loadOrCreateKey читает приватный ключ агента или создаёт новый.
func (a *Agent) loadOrCreateKey() (*ecdsa.PrivateKey, []byte, error) {
	if raw, err := os.ReadFile(a.keyPath()); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if key, perr := x509.ParseECPrivateKey(block.Bytes); perr == nil {
				return key, raw, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(a.keyPath(), keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	return key, keyPEM, nil
}

// savePanelURLs сохраняет новые адреса панели в состояние агента.
func (a *Agent) savePanelURLs(urls []string) error {
	raw, err := json.MarshalIndent(map[string]any{"urls": urls}, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(a.cfg.StateDir, "panel.json")
	if err := os.MkdirAll(a.cfg.StateDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	a.cfg.PanelURLs = urls
	if len(urls) > 0 {
		a.cfg.PanelURL = urls[0]
	}
	return nil
}

// loadPanelURLs подхватывает адреса, сохранённые при переносе панели.
func loadPanelURLs(stateDir, current string) (string, []string) {
	raw, err := os.ReadFile(filepath.Join(stateDir, "panel.json"))
	if err != nil {
		return current, nil
	}
	var saved struct {
		URLs []string `json:"urls"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil || len(saved.URLs) == 0 {
		return current, nil
	}
	return saved.URLs[0], saved.URLs
}

// baseURL превращает адрес панели в https-базу.
func (a *Agent) baseURL() string {
	u := a.cfg.PanelURL
	u = strings.TrimSuffix(u, "/")
	u = strings.Replace(u, "wss://", "https://", 1)
	u = strings.Replace(u, "ws://", "http://", 1)
	return u
}

func (a *Agent) wsURL() string {
	return strings.TrimSuffix(a.baseURL(), "/") + "/api/agent/connect"
}

// rootCAs загружает сертификат панели.
func (a *Agent) rootCAs() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	paths := []string{a.cfg.CAFile, filepath.Join(a.cfg.StateDir, "ca.pem")}
	loaded := false
	for _, p := range paths {
		if p == "" {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if pool.AppendCertsFromPEM(raw) {
			loaded = true
		}
	}
	if !loaded {
		return nil, errors.New("не найден сертификат панели (ca.pem)")
	}
	return pool, nil
}

func (a *Agent) tlsConfig() (*tls.Config, error) {
	roots, err := a.rootCAs()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
		ServerName: serverName(a.cfg.PanelURL),
	}
	if cert, err := tls.LoadX509KeyPair(a.certPath(), a.keyPath()); err == nil {
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func (a *Agent) httpClient() (*http.Client, error) {
	tcfg, err := a.tlsConfig()
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{TLSClientConfig: tcfg}
	return &http.Client{Transport: transport, Timeout: 30 * time.Second}, nil
}

func (a *Agent) postJSON(ctx context.Context, url string, in, out any, client *http.Client) error {
	if client == nil {
		c, err := a.httpClient()
		if err != nil {
			return err
		}
		client = c
	}
	return postJSONWith(ctx, client, url, in, out)
}

func postJSONWith(ctx context.Context, client *http.Client, url string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(raw))
		}
		return fmt.Errorf("панель ответила %d: %s", resp.StatusCode, e.Message)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// dial открывает WebSocket поверх mTLS, перебирая известные адреса панели.
func (a *Agent) dial(ctx context.Context) (*websocket.Conn, error) {
	tcfg, err := a.tlsConfig()
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tcfg}}

	candidates := append([]string{}, a.cfg.PanelURLs...)
	if a.cfg.PanelURL != "" {
		candidates = append(candidates, a.cfg.PanelURL)
	}
	seen := map[string]bool{}
	var lastErr error
	for _, base := range candidates {
		if base == "" || seen[base] {
			continue
		}
		seen[base] = true
		wsURL := strings.TrimSuffix(strings.Replace(strings.Replace(base, "wss://", "https://", 1),
			"ws://", "http://", 1), "/") + "/api/agent/connect"
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		ws, _, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPClient: client})
		cancel()
		if err == nil {
			return ws, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("нет адресов панели")
	}
	return nil, fmt.Errorf("подключение к панели: %w", lastErr)
}

// serverName извлекает имя из URL панели.
func serverName(raw string) string {
	s := raw
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	return s
}
