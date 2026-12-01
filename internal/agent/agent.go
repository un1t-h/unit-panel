// Package agent — процесс на управляемом узле: исходящее mTLS-соединение
// с панелью, отчёт о состоянии, выполнение команд из белого списка.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/miekg/dns"

	"vpnpanel/internal/protocol"
	"vpnpanel/internal/routing"
	"vpnpanel/internal/version"
)

// wsReadLimit — максимальный размер сообщения панели. Дефолтные 32 КБ
// недостаточны для apply-документа с AWG/TT-конфигами.
const wsReadLimit = 8 << 20

// Config — настройки агента (файл agent.json).
type Config struct {
	// PanelURL — адрес панели для агентов, например https://10.0.0.1:8444.
	PanelURL string `json:"panel_url"`
	// Token — одноразовый токен регистрации.
	Token string `json:"token"`
	// StateDir — каталог состояния (ключ, сертификат).
	StateDir string `json:"state_dir"`
	// CAFile — PEM сертификата панели.
	CAFile string `json:"ca_file"`
	// Name — имя узла (для журналов).
	Name string `json:"name"`
	// PanelURLs — дополнительные адреса панели (после переноса).
	PanelURLs []string `json:"panel_urls,omitempty"`
}

// LoadConfig читает конфигурацию из файла.
func LoadConfig(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("конфигурация агента: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("конфигурация агента: %w", err)
	}
	if cfg.StateDir == "" {
		cfg.StateDir = filepath.Dir(path)
	}
	if cfg.PanelURL == "" && len(cfg.PanelURLs) == 0 {
		return Config{}, errors.New("в конфигурации нет panel_url")
	}
	primary, urls := loadPanelURLs(cfg.StateDir, cfg.PanelURL)
	cfg.PanelURL = primary
	if len(urls) > 0 {
		cfg.PanelURLs = urls
	}
	return cfg, nil
}

// Agent — работающий агент.
type Agent struct {
	cfg Config
	log *slog.Logger

	mu     sync.Mutex
	conn   *websocket.Conn
	nodeID int64

	// Маршрутизация и DNS (этап 5).
	cfgRouting  *routingConf
	dnsEngine   *routing.Engine
	dnsEngineMu sync.RWMutex
	dnsMu       sync.Mutex
	dnsServers  []*dns.Server
	upstreams   []string

	healthMu     sync.Mutex
	healthCancel context.CancelFunc
}

// New создаёт агента.
func New(cfg Config, log *slog.Logger) *Agent {
	if log == nil {
		log = slog.Default()
	}
	return &Agent{cfg: cfg, log: log, upstreams: normalizeUpstreams(nil)}
}

// Run поднимает агента и блокируется до отмены контекста.
func (a *Agent) Run(ctx context.Context) error {
	id, err := a.ensureIdentity(ctx)
	if err != nil {
		return err
	}
	a.nodeID = id
	a.log.Info("агент аутентифицирован", "node_id", id, "panel", a.cfg.PanelURL)

	// После перезагрузки узла ядро теряет ip rule/маршруты/nft. Восстанавливаем
	// последний применённый документ до подключения к панели.
	a.restoreApplied(ctx)

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			a.log.Warn("соединение с панелью потеряно", "error", err, "retry_in", backoff.String())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

// session устанавливает соединение и обслуживает его до обрыва.
func (a *Agent) session(ctx context.Context) error {
	ws, err := a.dial(ctx)
	if err != nil {
		return err
	}
	ws.SetReadLimit(wsReadLimit)
	defer ws.Close(websocket.StatusNormalClosure, "bye")

	a.mu.Lock()
	a.conn = ws
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.conn = nil
		a.mu.Unlock()
	}()

	hello := protocol.Hello{
		AgentVersion:    version.Version,
		ProtocolVersion: protocol.Version,
		Hostname:        hostname(),
		OS:              osName(),
		Arch:            archName(),
		Kernel:          kernelVersion(),
		DockerVersion:   a.dockerVersion(ctx),
		Resources:       a.resources(),
		StartedAt:       time.Now().Unix(),
	}
	if err := writeMsg(ctx, ws, protocol.TypeHello, "", hello); err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() { errCh <- a.readLoop(ctx, ws) }()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return err
		case <-ticker.C:
			hb := protocol.Heartbeat{
				At:         time.Now().Unix(),
				Resources:  a.resources(),
				Containers: a.containers(ctx),
			}
			if err := writeMsg(ctx, ws, protocol.TypeHeartbeat, "", hb); err != nil {
				return err
			}
		}
	}
}

// readLoop читает сообщения панели.
func (a *Agent) readLoop(ctx context.Context, ws *websocket.Conn) error {
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			a.log.Warn("некорректное сообщение панели", "error", err)
			continue
		}
		switch env.Type {
		case protocol.TypeCommand:
			go a.handleCommand(ctx, ws, env)
		default:
			a.log.Debug("пропущено сообщение", "type", env.Type)
		}
	}
}

// handleCommand выполняет команду из белого списка.
func (a *Agent) handleCommand(ctx context.Context, ws *websocket.Conn, env protocol.Envelope) {
	var cmd protocol.Command
	if err := json.Unmarshal(env.Payload, &cmd); err != nil {
		a.respond(ctx, ws, env.ID, protocol.Result{Error: "некорректная команда"})
		return
	}
	res := a.execute(ctx, cmd)
	a.respond(ctx, ws, env.ID, res)
}

func (a *Agent) respond(ctx context.Context, ws *websocket.Conn, id string, res protocol.Result) {
	if err := writeMsg(ctx, ws, protocol.TypeResult, id, res); err != nil {
		a.log.Warn("не удалось отправить ответ", "error", err)
	}
}

// sendEvent передаёт событие панели (если соединение есть).
func (a *Agent) sendEvent(ctx context.Context, typ, severity, message, details string) {
	a.mu.Lock()
	ws := a.conn
	a.mu.Unlock()
	if ws == nil {
		return
	}
	_ = writeMsg(ctx, ws, protocol.TypeEvent, "", protocol.Event{
		At: time.Now().Unix(), Type: typ, Severity: severity, Message: message, Details: details,
	})
}

// execute — белый список операций (ТЗ §4.3).
func (a *Agent) execute(ctx context.Context, cmd protocol.Command) protocol.Result {
	switch cmd.Name {
	case protocol.CmdPing:
		return protocol.Result{OK: true}
	case protocol.CmdStatus, protocol.CmdCollect:
		data := protocol.StatusData{
			Hostname:      hostname(),
			OS:            osName(),
			Arch:          archName(),
			Kernel:        kernelVersion(),
			DockerVersion: a.dockerVersion(ctx),
			AgentVersion:  version.Version,
			Resources:     a.resources(),
			Containers:    a.containers(ctx),
		}
		raw, _ := json.Marshal(data)
		return protocol.Result{OK: true, Data: raw}
	case protocol.CmdLogs:
		var args protocol.LogsArgs
		if len(cmd.Args) > 0 {
			_ = json.Unmarshal(cmd.Args, &args)
		}
		if args.Lines <= 0 || args.Lines > 2000 {
			args.Lines = 200
		}
		out, err := a.logsViaAPI(ctx, args.Container, args.Lines)
		if err != nil {
			return protocol.Result{Error: err.Error()}
		}
		raw, _ := json.Marshal(protocol.LogsData{Container: args.Container, Lines: out})
		return protocol.Result{OK: true, Data: raw}
	case protocol.CmdApply:
		var req ApplyRequest
		if err := json.Unmarshal(cmd.Args, &req); err != nil {
			return protocol.Result{Error: "некорректный документ ревизии"}
		}
		res := a.applyRevision(ctx, req)
		raw, _ := json.Marshal(res.Result)
		return protocol.Result{OK: true, Data: raw}
	case protocol.CmdRollback:
		return protocol.Result{Error: "откат выполняется применением предыдущей ревизии"}
	case protocol.CmdPanelEndpoints:
		var args struct {
			URLs []string `json:"urls"`
		}
		if len(cmd.Args) > 0 {
			_ = json.Unmarshal(cmd.Args, &args)
		}
		if len(args.URLs) == 0 {
			return protocol.Result{Error: "не переданы адреса панели"}
		}
		if err := a.savePanelURLs(args.URLs); err != nil {
			return protocol.Result{Error: err.Error()}
		}
		a.log.Info("получены новые адреса панели", "urls", strings.Join(args.URLs, ","))
		// Рвём текущее соединение, чтобы переподключиться по новому адресу.
		go func() {
			time.Sleep(500 * time.Millisecond)
			a.mu.Lock()
			ws := a.conn
			a.mu.Unlock()
			if ws != nil {
				_ = ws.Close(websocket.StatusNormalClosure, "смена адреса панели")
			}
		}()
		return protocol.Result{OK: true}
	case "awg.dump":
		var args struct {
			Container string `json:"container"`
			Iface     string `json:"iface"`
		}
		if len(cmd.Args) > 0 {
			_ = json.Unmarshal(cmd.Args, &args)
		}
		if args.Container == "" {
			args.Container = "vpnpanel-awg"
		}
		if args.Iface == "" {
			args.Iface = "awg0"
		}
		out, err := a.execInContainer(ctx, args.Container, []string{"awg", "show", args.Iface, "dump"})
		if err != nil {
			return protocol.Result{Error: err.Error()}
		}
		raw, _ := json.Marshal(protocol.LogsData{Container: args.Container, Lines: out})
		return protocol.Result{OK: true, Data: raw}
	case protocol.CmdExitProbe:
		var args protocol.ExitProbeArgs
		if len(cmd.Args) > 0 {
			_ = json.Unmarshal(cmd.Args, &args)
		}
		return a.probeExit(ctx, args)
	default:
		return protocol.Result{Error: "операция не разрешена: " + cmd.Name}
	}
}

// writeMsg отправляет сообщение в конверте.
func writeMsg(ctx context.Context, ws *websocket.Conn, typ, id string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	env := protocol.Envelope{Type: typ, ID: id, Payload: raw}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, data)
}
