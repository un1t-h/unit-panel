package tt

import (
	"strings"
	"testing"
)

func TestServerFiles(t *testing.T) {
	files := ServerFiles(ServerOptions{
		Hostname: "203.0.113.7",
		Port:     443,
		Users:    map[string]string{"link-a": "s3cret", "link-b": "other"},
		CertPEM:  []byte("CERT"),
		KeyPEM:   []byte("KEY"),
	})
	for _, name := range []string{"vpn.toml", "hosts.toml", "credentials.toml", "certs/cert.pem", "certs/key.pem"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("нет файла %s", name)
		}
	}
	vpn := files["vpn.toml"]
	for _, want := range []string{
		`listen_address = "0.0.0.0:443"`,
		`credentials_file = "/config/credentials.toml"`,
		"[listen_protocols.http2]",
		"[forward_protocol]",
		"per_client_metrics = true",
	} {
		if !strings.Contains(vpn, want) {
			t.Errorf("в vpn.toml нет %q\n%s", want, vpn)
		}
	}
	hosts := files["hosts.toml"]
	if !strings.Contains(hosts, `hostname = "203.0.113.7"`) ||
		!strings.Contains(hosts, "/config/certs/cert.pem") {
		t.Errorf("hosts.toml неверен:\n%s", hosts)
	}
	creds := files["credentials.toml"]
	if strings.Count(creds, "[[client]]") != 2 {
		t.Errorf("ожидалось два клиента:\n%s", creds)
	}
	if !strings.Contains(creds, `username = "link-a"`) || !strings.Contains(creds, `password = "s3cret"`) {
		t.Errorf("учётные данные не попали в файл:\n%s", creds)
	}
	if files["certs/key.pem"] != "KEY" {
		t.Error("ключ сертификата не передан")
	}
}

func TestClientConfigTUN(t *testing.T) {
	cfg := ClientConfig(ClientOptions{
		Hostname:     "203.0.113.7",
		Addresses:    []string{"203.0.113.7:443"},
		Username:     "link-a",
		Password:     "s3cret",
		Certificate:  []byte("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"),
		DNSUpstreams: []string{"1.1.1.1"},
	})
	for _, want := range []string{
		"[endpoint]", `hostname = "203.0.113.7"`, `addresses = ["203.0.113.7:443"]`,
		`username = "link-a"`, `password = "s3cret"`, `upstream_protocol = "http2"`,
		"[listener.tun]", `device_name = "tt0"`, "included_routes", "mtu_size = 1350",
		"-----BEGIN CERTIFICATE-----",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("в клиентском конфиге нет %q\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "[listener.socks]") {
		t.Error("по умолчанию клиент должен поднимать TUN, а не SOCKS")
	}
}

func TestClientConfigSocks(t *testing.T) {
	cfg := ClientConfig(ClientOptions{
		Hostname:    "10.0.0.1",
		Addresses:   []string{"10.0.0.1:443"},
		Username:    "u",
		Password:    "p",
		SocksListen: "127.0.0.1:1080",
	})
	if !strings.Contains(cfg, "[listener.socks]") || !strings.Contains(cfg, `address = "127.0.0.1:1080"`) {
		t.Errorf("SOCKS-режим не сформирован:\n%s", cfg)
	}
	if strings.Contains(cfg, "[listener.tun]") {
		t.Error("в SOCKS-режиме TUN не нужен")
	}
}
