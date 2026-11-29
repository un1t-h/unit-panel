// Command vpnpanel — панель управления VPN-инфраструктурой.
//
// Режимы: panel (по умолчанию), agent, version.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"vpnpanel/internal/config"
	"vpnpanel/internal/panel"
	"vpnpanel/internal/version"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func run() error {
	args := os.Args[1:]
	mode := "panel"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, args = args[0], args[1:]
	}

	switch mode {
	case "version", "--version", "-v":
		fmt.Printf("vpnpanel %s (protocol %d)\n", version.String(), version.ProtocolVersion)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	case "panel":
	case "agent":
		return runAgent(args)
	default:
		return fmt.Errorf("неизвестный режим %q (допустимо: panel, agent, version)", mode)
	}

	log := newLogger(envDefault("VPNPANEL_LOG_LEVEL", "info"))
	slog.SetDefault(log)

	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("каталог данных %s: %w", cfg.DataDir, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := panel.ApplyPendingImport(cfg.DataDir, log); err != nil {
		log.Warn("не удалось применить импорт резервной копии", "error", err)
	}

	p, err := panel.New(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer p.Close()

	log.Info("панель запускается",
		"version", version.Version,
		"mode", string(cfg.Mode),
		"data_dir", cfg.DataDir,
	)
	return p.Serve(ctx)
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	handler := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format(time.RFC3339))
				}
			}
			return a
		},
	})
	return slog.New(handler)
}

func envDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

const usage = `vpnpanel — панель управления VPN-инфраструктурой

Использование:
  vpnpanel [panel]     запустить панель (по умолчанию)
  vpnpanel agent       запустить агент узла (этап 2)
  vpnpanel version     показать версию

Переменные окружения:
  VPNPANEL_DATA_DIR    каталог состояния (по умолчанию /data)
  VPNPANEL_LISTEN      адрес прослушивания (по умолчанию 127.0.0.1:8443)
  VPNPANEL_TLS         off | auto (самоподписанный сертификат)
  VPNPANEL_TLS_CERT    путь к сертификату (PEM), если не auto
  VPNPANEL_TLS_KEY     путь к ключу (PEM)
  VPNPANEL_MODE        separate | node
  VPNPANEL_LOG_LEVEL   info | debug | warn | error
  VPNPANEL_MASTER_KEY  мастер-ключ (base64), иначе читается из <data>/master.key
  VPNPANEL_TRUST_PROXY доверять X-Forwarded-For/Host (true/false)
`
