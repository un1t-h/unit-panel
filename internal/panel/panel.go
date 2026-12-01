// Package panel — плоскость управления: HTTP API, аутентификация, сессии.
package panel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"vpnpanel/internal/ca"
	"vpnpanel/internal/config"
	"vpnpanel/internal/secret"
	"vpnpanel/internal/store"
	"vpnpanel/internal/version"
)

const (
	sessionTTL     = 12 * time.Hour
	sessionIdleTTL = 2 * time.Hour
	setupTokenFile = "setup-token"
	cookieName     = "vp_session"
)

// Panel — экземпляр панели.
type Panel struct {
	cfg      config.Config
	st       *store.Store
	master   []byte
	secrets  *secret.Box
	totpBox  *secret.Box
	ca       *ca.CA
	hub      *hub
	log      *slog.Logger
	srv      *http.Server
	started  time.Time
	nowFn    func() time.Time
	limiter  *limiter
	authSem  chan struct{}
	mu       sync.Mutex
	listener net.Listener
	tlsConf  *tls.Config

	counters *counterCache

	agentListen   string
	agentCert     *tls.Certificate
	agentCertSANs string
	jobs          *jobRunner
	fo            *failoverMonitor
	applyMu       sync.Mutex
	appliedAt     map[int64]time.Time
}

// New создаёт панель: открывает базу, готовит мастер-ключ и TLS.
func New(ctx context.Context, cfg config.Config, log *slog.Logger) (*Panel, error) {
	if log == nil {
		log = slog.Default()
	}
	st, err := store.Open(ctx, filepath.Join(cfg.DataDir, "vpnpanel.db"))
	if err != nil {
		return nil, err
	}
	master, err := secret.LoadMasterKey(cfg.DataDir, os.Getenv("VPNPANEL_MASTER_KEY"), true)
	if err != nil {
		st.Close()
		return nil, err
	}
	box, err := secret.NewBox(master, "secrets")
	if err != nil {
		st.Close()
		return nil, err
	}
	totpBox, err := secret.NewBox(master, "totp")
	if err != nil {
		st.Close()
		return nil, err
	}
	caBox, err := secret.NewBox(master, "ca")
	if err != nil {
		st.Close()
		return nil, err
	}
	authority, err := ca.LoadOrCreate(filepath.Join(cfg.DataDir, "ca"), caBox)
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("центр сертификации: %w", err)
	}
	p := &Panel{
		cfg:         cfg,
		st:          st,
		master:      master,
		secrets:     box,
		totpBox:     totpBox,
		ca:          authority,
		log:         log,
		started:     time.Now(),
		nowFn:       time.Now,
		limiter:     newLimiter(),
		authSem:     make(chan struct{}, 2),
		counters:    newCounterCache(),
		agentListen: cfg.AgentListen,
		jobs:        newJobRunner(log),
		fo:          newFailoverMonitor(),
		appliedAt:   map[int64]time.Time{},
	}
	p.hub = newHub(p)
	if err := p.redactStoredRevisions(ctx); err != nil {
		log.Warn("не удалось очистить старые ревизии от секретов", "error", err)
	}
	return p, nil
}

// Store открывает доступ к базе (для планировщика и тестов).
func (p *Panel) Store() *store.Store { return p.st }

// Close освобождает ресурсы.
func (p *Panel) Close() error {
	p.mu.Lock()
	ln := p.listener
	p.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	return p.st.Close()
}

// DisplayAddress — адрес, который видит пользователь (снаружи контейнера).
func (p *Panel) DisplayAddress() string {
	if p.cfg.Published != "" {
		return p.cfg.Published
	}
	return p.Listener()
}

// Listener возвращает текущий адрес прослушивания.
func (p *Panel) Listener() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return p.cfg.Listen
	}
	return p.listener.Addr().String()
}

// Serve запускает HTTP-сервер и блокируется до остановки контекста.
//
// Смена адреса (Rebind) закрывает старый listener: это нормальное событие,
// а не повод завершать процесс, поэтому цикл продолжает работу.
func (p *Panel) Serve(ctx context.Context) error {
	addr, tlsMode := p.effectiveAccess(ctx)
	ln, tlsConf, err := p.listen(addr, tlsMode)
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.listener = ln
	p.tlsConf = tlsConf
	p.mu.Unlock()

	p.srv = &http.Server{
		Handler:           p.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(p.log.Handler(), slog.LevelWarn),
	}
	if tlsConf != nil {
		p.srv.TLSConfig = tlsConf
	}

	if err := p.ensureSetupToken(ctx); err != nil {
		p.log.Warn("не удалось подготовить код первичной настройки", "error", err)
	}
	if err := p.startAgentServer(ctx); err != nil {
		p.log.Error("не удалось запустить слушатель агентов", "error", err)
	}

	serveErr := make(chan error, 4)
	go func() { serveErr <- p.serveOn(ln, tlsConf) }()

	go p.janitor(ctx)
	go p.statsLoop2(ctx)
	go p.listsLoop(ctx)
	go p.startFailover(ctx)
	go p.startReconcile(ctx)
	go p.startBalancer(ctx)
	go p.backupLoop(ctx)

	for {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return p.srv.Shutdown(shutdownCtx)
		case err := <-serveErr:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				p.mu.Lock()
				current := p.listener
				p.mu.Unlock()
				if current != ln {
					// Listener заменён через Rebind — продолжаем ждать остановки.
					continue
				}
				return err
			}
			return err
		}
	}
}

// serveOn запускает обслуживание на конкретном listener.
func (p *Panel) serveOn(ln net.Listener, tlsConf *tls.Config) error {
	if tlsConf != nil {
		return p.srv.ServeTLS(ln, "", "")
	}
	return p.srv.Serve(ln)
}

// Rebind переключает панель на новый адрес без перезапуска процесса.
func (p *Panel) Rebind(ctx context.Context, addr string, tlsMode config.TLSMode) error {
	ln, tlsConf, err := p.listen(addr, tlsMode)
	if err != nil {
		return err
	}

	p.mu.Lock()
	old := p.listener
	p.listener = ln
	p.tlsConf = tlsConf
	p.mu.Unlock()

	if tlsConf != nil {
		p.srv.TLSConfig = tlsConf
	}

	go func() {
		serveErr := p.serveOn(ln, tlsConf)
		if serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && !errors.Is(serveErr, http.ErrServerClosed) {
			p.log.Error("ошибка сервера после смены адреса", "error", serveErr)
		}
	}()
	if old != nil {
		_ = old.Close()
	}
	_ = ctx
	return nil
}

func (p *Panel) listen(addr string, tlsMode config.TLSMode) (net.Listener, *tls.Config, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось занять %s: %w", addr, err)
	}
	if tlsMode != config.TLSAuto {
		return ln, nil, nil
	}
	cert, err := p.ensureTLSCert(addr)
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	return ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// effectiveAccess возвращает адрес и режим TLS с учётом сохранённой настройки.
func (p *Panel) effectiveAccess(ctx context.Context) (string, config.TLSMode) {
	addr := p.cfg.Listen
	mode := p.cfg.TLS
	if v, ok, err := p.st.Setting(ctx, "access.listen"); err == nil && ok && v != "" {
		addr = v
	}
	if v, ok, err := p.st.Setting(ctx, "access.tls"); err == nil && ok && v != "" {
		mode = config.TLSMode(v)
	}
	return addr, mode
}

// ensureTLSCert загружает или создаёт самоподписанный сертификат с IP в SAN.
func (p *Panel) ensureTLSCert(addr string) (tls.Certificate, error) {
	dir := filepath.Join(p.cfg.DataDir, "tls")
	certPath := p.cfg.TLSCert
	keyPath := p.cfg.TLSKey
	custom := certPath != ""
	if !custom {
		certPath = filepath.Join(dir, "cert.pem")
		keyPath = filepath.Join(dir, "key.pem")
	}
	if custom {
		return tls.LoadX509KeyPair(certPath, keyPath)
	}
	if cert, ok := loadUsableCert(certPath, keyPath, addr); ok {
		return cert, nil
	}
	certPEM, keyPEM, err := selfSigned(addr, p.cfg.TLSHosts)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	if err := secret.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := secret.WriteFileAtomic(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// loadUsableCert читает автоматически выпущенный сертификат и проверяет, что
// он ещё действителен и покрывает текущий адрес прослушивания. Иначе после
// смены IP панель годами отдавала бы старый сертификат с чужим SAN.
func loadUsableCert(certPath, keyPath, addr string) (tls.Certificate, bool) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, false
	}
	leaf := cert.Leaf
	if leaf == nil && len(cert.Certificate) > 0 {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, false
		}
		cert.Leaf = leaf
	}
	if leaf == nil {
		return tls.Certificate{}, false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter.Add(-24*time.Hour)) {
		return tls.Certificate{}, false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch host {
	case "", "0.0.0.0", "::":
		return cert, true
	}
	if leaf.VerifyHostname(host) != nil {
		return tls.Certificate{}, false
	}
	return cert, true
}

func selfSigned(addr string, extraHosts []string) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "vpnpanel"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Собираем SAN без дублей: адрес прослушивания, localhost и loopback.
	seen := map[string]bool{}
	addIP := func(ip net.IP) {
		if ip == nil || seen[ip.String()] {
			return
		}
		seen[ip.String()] = true
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	}
	switch {
	case host == "" || host == "0.0.0.0" || host == "::":
	case net.ParseIP(host) != nil:
		addIP(net.ParseIP(host))
	default:
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	// Имена/IP, по которым панель доступна снаружи (Docker публикует порт).
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	addIP(net.IPv4(127, 0, 0, 1))
	addIP(net.IPv6loopback)

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ensureSetupToken создаёт одноразовый код первичной настройки, если админа ещё нет.
func (p *Panel) ensureSetupToken(ctx context.Context) error {
	has, err := p.st.HasAdmin(ctx)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	path := filepath.Join(p.cfg.DataDir, setupTokenFile)
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	token, err := secret.Token(24)
	if err != nil {
		return err
	}
	if err := secret.WriteFileAtomic(path, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	p.log.Warn("панель не настроена: введите код первичной настройки из файла " + path)
	return nil
}

// SetupToken возвращает текущий код первичной настройки (для install.sh и тестов).
func (p *Panel) SetupToken() (string, error) {
	raw, err := os.ReadFile(filepath.Join(p.cfg.DataDir, setupTokenFile))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// janitor периодически чистит сессии и старые записи попыток.
func (p *Panel) janitor(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := p.st.PurgeExpiredSessions(ctx); err != nil {
				p.log.Warn("очистка сессий", "error", err)
			}
			if err := p.st.PurgeLoginAttempts(ctx, time.Now().Add(-30*24*time.Hour).Unix()); err != nil {
				p.log.Warn("очистка попыток входа", "error", err)
			}
			p.limiter.purge(time.Now().Add(-24 * time.Hour))
		}
	}
}

// info собирает сведения о процессе для API.
func (p *Panel) info(ctx context.Context) map[string]any {
	schema, _ := p.st.MigrateVersion(ctx)
	return map[string]any{
		"version":          version.Version,
		"version_full":     version.String(),
		"protocol_version": version.ProtocolVersion,
		"mode":             string(p.cfg.Mode),
		"listen":           p.DisplayAddress(),
		"tls":              p.tlsEnabled(),
		"public_warning":   p.publicListenWarning(),
		"data_dir":         p.cfg.DataDir,
		"schema_version":   schema,
		"started_at":       p.started.UTC().Format(time.RFC3339),
		"now":              p.now().UTC().Format(time.RFC3339),
	}
}

func (p *Panel) tlsEnabled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return p.cfg.TLS == config.TLSAuto
	}
	return p.tlsConf != nil
}

func (p *Panel) publicListenWarning() bool {
	addr := p.Listener()
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func (p *Panel) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}
