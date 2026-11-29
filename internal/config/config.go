// Package config читает конфигурацию панели из окружения.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// Mode описывает режим размещения панели (ТЗ §4.4).
type Mode string

const (
	// ModeSeparate — панель на отдельном сервере.
	ModeSeparate Mode = "separate"
	// ModeNode — панель на одном из управляемых узлов.
	ModeNode Mode = "node"
)

// TLSMode описывает, как панель отдаёт HTTPS.
type TLSMode string

const (
	// TLSOff — только HTTP (доступ через SSH-туннель или VPN).
	TLSOff TLSMode = "off"
	// TLSAuto — самоподписанный сертификат, генерируется при первом запуске.
	TLSAuto TLSMode = "auto"
)

// Config — статическая конфигурация процесса.
type Config struct {
	DataDir     string
	Listen      string
	AgentListen string
	TLS         TLSMode
	TLSCert     string
	TLSKey      string
	Mode        Mode
	TrustProxy  bool
	LogLevel    string
}

// FromEnv собирает конфигурацию из переменных окружения с безопасными значениями по умолчанию.
func FromEnv() (Config, error) {
	c := Config{
		DataDir:     env("VPNPANEL_DATA_DIR", "/data"),
		Listen:      env("VPNPANEL_LISTEN", "127.0.0.1:8443"),
		AgentListen: env("VPNPANEL_AGENT_LISTEN", "0.0.0.0:8444"),
		TLS:         TLSMode(strings.ToLower(env("VPNPANEL_TLS", string(TLSOff)))),
		TLSCert:     env("VPNPANEL_TLS_CERT", ""),
		TLSKey:      env("VPNPANEL_TLS_KEY", ""),
		Mode:        Mode(strings.ToLower(env("VPNPANEL_MODE", string(ModeSeparate)))),
		TrustProxy:  env("VPNPANEL_TRUST_PROXY", "false") == "true",
		LogLevel:    strings.ToLower(env("VPNPANEL_LOG_LEVEL", "info")),
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	if abs, err := filepath.Abs(c.DataDir); err == nil {
		c.DataDir = abs
	}
	return c, nil
}

// Validate проверяет значения, которые нельзя исправить молча.
func (c Config) Validate() error {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("некорректный адрес прослушивания %q: %w", c.Listen, err)
	}
	if _, _, err := net.SplitHostPort(c.AgentListen); err != nil {
		return fmt.Errorf("некорректный адрес слушателя агентов %q: %w", c.AgentListen, err)
	}
	switch c.TLS {
	case TLSOff, TLSAuto:
	default:
		return fmt.Errorf("неизвестный режим TLS %q (допустимо: off, auto)", c.TLS)
	}
	switch c.Mode {
	case ModeSeparate, ModeNode:
	default:
		return fmt.Errorf("неизвестный режим размещения %q (допустимо: separate, node)", c.Mode)
	}
	if c.TLS == TLSAuto {
		if (c.TLSCert == "") != (c.TLSKey == "") {
			return fmt.Errorf("нужно указать либо оба файла TLS, либо ни одного")
		}
	}
	return nil
}

// IsPublicListen сообщает, слушает ли панель на публичном адресе.
// Проверка нужна для предупреждения в интерфейсе (ТЗ §11).
func (c Config) IsPublicListen() bool {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	if host == "localhost" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return !isPrivate(ip)
}

// isPrivate возвращает true для loopback, link-local и приватных диапазонов.
func isPrivate(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}
