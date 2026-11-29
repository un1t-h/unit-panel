// Package tt генерирует конфигурации TrustTunnel (сервер и клиент).
//
// Проверено по первоисточникам (docs/research.md §3): сервер читает
// vpn.toml + hosts.toml + credentials.toml (+ rules.toml), клиент — TOML
// с секциями [endpoint] и [listener.tun]/[listener.socks].
package tt

import (
	"fmt"
	"sort"
	"strings"
)

// ServerOptions — параметры endpoint.
type ServerOptions struct {
	Hostname     string // адрес, который клиент видит в SNI и сертификате
	Port         int
	Metrics      string // адрес метрик, например 127.0.0.1:1987
	Users        map[string]string
	CertPEM      []byte
	KeyPEM       []byte
	AllowPrivate bool
}

// ServerFiles возвращает файлы конфигурации сервера (путь → содержимое).
func ServerFiles(o ServerOptions) map[string]string {
	port := o.Port
	if port == 0 {
		port = 443
	}
	metrics := o.Metrics
	if metrics == "" {
		metrics = "127.0.0.1:1987"
	}
	var vpn strings.Builder
	fmt.Fprintf(&vpn, "listen_address = \"0.0.0.0:%d\"\n", port)
	vpn.WriteString("ipv6_available = false\n")
	fmt.Fprintf(&vpn, "allow_private_network_connections = %t\n", o.AllowPrivate)
	vpn.WriteString("tls_handshake_timeout_secs = 10\n")
	vpn.WriteString("client_listener_timeout_secs = 600\n")
	vpn.WriteString("credentials_file = \"/config/credentials.toml\"\n")
	// Клиент TrustTunnel перед подключением проверяет доступность endpoint
	// HTTPS-запросом на ping-хэндлер; без него он не подключается.
	vpn.WriteString("ping_enable = true\n")
	vpn.WriteString("ping_path = \"/ping\"\n")
	vpn.WriteString("\n[listen_protocols]\n\n[listen_protocols.http2]\n")
	vpn.WriteString("initial_connection_window_size = 8388608\n")
	vpn.WriteString("initial_stream_window_size = 131072\n")
	vpn.WriteString("max_concurrent_streams = 1000\n")
	vpn.WriteString("\n[forward_protocol]\ndirect = {}\n")
	vpn.WriteString("\n[metrics]\n")
	fmt.Fprintf(&vpn, "address = %q\n", metrics)
	vpn.WriteString("per_client_metrics = true\n")

	hosts := fmt.Sprintf(`# TLS-хост для туннеля; сертификат выпущен панелью (IP в SAN).
[[main_hosts]]
hostname = %q
cert_chain_path = "/config/certs/cert.pem"
private_key_path = "/config/certs/key.pem"
`, o.Hostname)

	var creds strings.Builder
	names := make([]string, 0, len(o.Users))
	for name := range o.Users {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		creds.WriteString("[[client]]\n")
		fmt.Fprintf(&creds, "username = %q\n", name)
		fmt.Fprintf(&creds, "password = %q\n\n", o.Users[name])
	}

	return map[string]string{
		"vpn.toml":         vpn.String(),
		"hosts.toml":       hosts,
		"credentials.toml": creds.String(),
		"certs/cert.pem":   string(o.CertPEM),
		"certs/key.pem":    string(o.KeyPEM),
	}
}

// ClientOptions — параметры клиента.
type ClientOptions struct {
	Hostname     string
	Addresses    []string
	Username     string
	Password     string
	Certificate  []byte // CA панели в PEM
	Upstream     string // http2 | http3
	MTU          int
	DeviceName   string
	TLSProfile   string
	DNSUpstreams []string
	SocksListen  string // если задано — вместо TUN поднимается SOCKS5
	Killswitch   bool
}

// ClientConfig рендерит trusttunnel_client.toml.
func ClientConfig(o ClientOptions) string {
	upstream := o.Upstream
	if upstream == "" {
		upstream = "http2"
	}
	mtu := o.MTU
	if mtu == 0 {
		mtu = 1350
	}
	device := o.DeviceName
	if device == "" {
		device = "tt0"
	}
	tlsProfile := o.TLSProfile
	if tlsProfile == "" {
		tlsProfile = "chrome"
	}

	var b strings.Builder
	b.WriteString("# создано панелью vpnpanel\n")
	b.WriteString("loglevel = \"info\"\n")
	b.WriteString("vpn_mode = \"general\"\n")
	fmt.Fprintf(&b, "killswitch_enabled = %t\n", o.Killswitch)
	b.WriteString("\n[endpoint]\n")
	fmt.Fprintf(&b, "hostname = %q\n", o.Hostname)
	fmt.Fprintf(&b, "addresses = [%s]\n", quoteList(o.Addresses))
	fmt.Fprintf(&b, "username = %q\n", o.Username)
	fmt.Fprintf(&b, "password = %q\n", o.Password)
	fmt.Fprintf(&b, "upstream_protocol = %q\n", upstream)
	fmt.Fprintf(&b, "tls_profile = %q\n", tlsProfile)
	if len(o.DNSUpstreams) > 0 {
		fmt.Fprintf(&b, "dns_upstreams = [%s]\n", quoteList(o.DNSUpstreams))
	}
	if len(o.Certificate) > 0 {
		b.WriteString("certificate = \"\"\"\n")
		b.WriteString(strings.TrimRight(string(o.Certificate), "\n"))
		b.WriteString("\n\"\"\"\n")
	}

	if o.SocksListen != "" {
		b.WriteString("\n[listener.socks]\n")
		fmt.Fprintf(&b, "address = %q\n", o.SocksListen)
		return b.String()
	}

	b.WriteString("\n[listener.tun]\n")
	fmt.Fprintf(&b, "device_name = %q\n", device)
	fmt.Fprintf(&b, "bound_if = \"\"\n")
	b.WriteString("included_routes = [\"0.0.0.0/0\"]\n")
	b.WriteString("excluded_routes = [\"0.0.0.0/8\", \"10.0.0.0/8\", \"169.254.0.0/16\", " +
		"\"172.16.0.0/12\", \"192.168.0.0/16\", \"224.0.0.0/3\"]\n")
	fmt.Fprintf(&b, "mtu_size = %d\n", mtu)
	b.WriteString("change_system_dns = false\n")
	return b.String()
}

func quoteList(items []string) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprintf("%q", item))
	}
	return strings.Join(parts, ", ")
}
