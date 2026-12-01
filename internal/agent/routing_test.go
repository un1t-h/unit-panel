package agent

import (
	"strings"
	"testing"
)

func TestRenderRoutingMarks(t *testing.T) {
	cfg := &routingConf{
		Enabled:    true,
		Mode:       "ru-direct",
		Mark:       1,
		TTTable:    880,
		TTIface:    "tt0",
		VPNSubnet:  "10.66.1.0/24",
		LocalPorts: []string{"8443", "8444"},
		AWGPort:    51820,
	}
	out := renderRouting(cfg)
	for _, want := range []string{
		"table inet vpnpanel {",
		"ip daddr @proxy4 meta mark set 0x1 return",
		"ip daddr @dyn_proxy4 meta mark set 0x1 return",
		"ip daddr @direct4 meta mark set 0x2 return",
		"ip daddr @dyn_direct4 meta mark set 0x2 return",
		"iifname \"tt0\" meta mark set 0x2 return",
		"ip daddr 10.66.1.0/24 meta mark set 0x2 return",
		"tcp sport 8443 meta mark set 0 return",
		"udp sport 51820 meta mark set 0 return",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("в правилах нет %q\n%s", want, out)
		}
	}
	// В режиме ru-direct всё, что не попало в direct-наборы, идёт в proxy.
	if !strings.Contains(out, "\n    meta mark set 0x1\n") {
		t.Errorf("нет финальной proxy-метки ru-direct\n%s", out)
	}
}

func TestRenderRoutingBlockedOnlyDefaultsDirect(t *testing.T) {
	cfg := &routingConf{Enabled: true, Mode: "blocked-only", Mark: 1, TTTable: 880, TTIface: "tt0"}
	out := renderRouting(cfg)
	if !strings.Contains(out, "\n    meta mark set 0x2\n") {
		t.Errorf("в blocked-only неизвестное должно идти напрямую\n%s", out)
	}
	if strings.Contains(out, "\n    meta mark set 0x1\n") {
		t.Errorf("в blocked-only не должно быть финальной proxy-метки\n%s", out)
	}
}

func TestRenderRoutingHostOutputIsDirect(t *testing.T) {
	cfg := &routingConf{Enabled: true, Mode: "ru-direct", Mark: 1, TTTable: 880, TTIface: "tt0"}
	out := renderRouting(cfg)
	idx := strings.Index(out, "chain vpn_out")
	if idx < 0 {
		t.Fatalf("нет chain vpn_out\n%s", out)
	}
	tail := out[idx:]
	if !strings.Contains(tail, "meta mark set 0x2 return") {
		t.Errorf("host output должен быть direct\n%s", tail)
	}
	if strings.Contains(tail, "@proxy4") || strings.Contains(tail, "@direct4") {
		t.Errorf("host output не должен зависеть от списков\n%s", tail)
	}
}

func TestRenderRoutingVPNSubnetFallback(t *testing.T) {
	cfg := &routingConf{Enabled: true, Mode: "blocked-only", Mark: 1, TTTable: 880, TTIface: "tt0"}
	out := renderRouting(cfg)
	if !strings.Contains(out, "ip daddr 10.66.0.0/16 meta mark set 0x2 return") {
		t.Errorf("нет fallback-подсети VPN\n%s", out)
	}
}

func TestRenderRoutingCustomMark(t *testing.T) {
	cfg := &routingConf{Enabled: true, Mode: "blocked-only", Mark: 0x10, TTTable: 881, TTIface: "tt1"}
	out := renderRouting(cfg)
	if !strings.Contains(out, "ip daddr @proxy4 meta mark set 0x10 return") {
		t.Errorf("proxy-метка должна следовать cfg.Mark\n%s", out)
	}
	if !strings.Contains(out, "ip daddr @direct4 meta mark set 0x11 return") {
		t.Errorf("direct-метка должна быть cfg.Mark+1\n%s", out)
	}
	if !strings.Contains(out, "iifname \"tt1\" meta mark set 0x11 return") {
		t.Errorf("интерфейс TT должен подставляться\n%s", out)
	}
}
