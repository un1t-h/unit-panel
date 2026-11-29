package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"vpnpanel/internal/agent"
	"vpnpanel/internal/version"
)

// runAgent запускает агент узла.
//
//	vpnpanel agent -config /config/agent.json
func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	cfgPath := fs.String("config", envDefault("VPNPANEL_AGENT_CONFIG", "/config/agent.json"),
		"путь к файлу конфигурации агента")
	if err := fs.Parse(args); err != nil {
		return err
	}

	log := newLogger(envDefault("VPNPANEL_LOG_LEVEL", "info"))
	slog.SetDefault(log)

	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	a := agent.New(cfg, log)
	log.Info("агент запускается", "version", version.Version, "panel", cfg.PanelURL, "state", cfg.StateDir)
	if err := a.Run(ctx); err != nil {
		return fmt.Errorf("агент остановлен: %w", err)
	}
	os.Exit(0)
	return nil
}
