package agent

import (
	"strings"
	"testing"
)

func testExit() exitConf {
	return exitConf{LinkID: 1, Container: "vpnpanel-tt-client-1", NetworkIP: "172.30.1.2", Table: 881, Mark: 0x11}
}

func TestRenderRoutingMarks(t *testing.T) {
	cfg := &routingConf{
		Enabled:     true,
		Mode:        "ru-direct",
		Exits:       []exitConf{testExit()},
		DefaultMark: 0x11,
		Assignments: []assignmentConf{{IP: "10.66.1.4", Mark: 0x12}},
		VPNSubnet:   "10.66.1.0/24",
		LocalPorts:  []string{"8443", "8444"},
		AWGPort:     51820,
	}
	out := renderRouting(cfg)
	for _, want := range []string{
		"table inet vpnpanel {",
		"ip saddr 10.66.1.0/24 ip daddr @proxy4 meta mark set 0x11 return",
		"ip saddr 10.66.1.0/24 ip daddr @dyn_proxy4 meta mark set 0x11 return",
		"ip saddr 10.66.1.0/24 ip daddr @direct4 meta mark set 0x2 return",
		"ip saddr 10.66.1.0/24 ip daddr @dyn_direct4 meta mark set 0x2 return",
		"ip saddr 10.66.1.4 meta mark set 0x12 return",
		"ip daddr 10.66.1.0/24 meta mark set 0x2 return",
		"tcp sport 8443 meta mark set 0 return",
		"udp sport 51820 meta mark set 0 return",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("в правилах нет %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "iifname") {
		t.Errorf("возвратный трафик должен определяться по daddr, а не по tt0\n%s", out)
	}
	// В режиме ru-direct всё, что не попало в direct-наборы, идёт в proxy.
	if !strings.Contains(out, "\n    ip saddr 10.66.1.0/24 meta mark set 0x11\n") {
		t.Errorf("нет финальной proxy-метки ru-direct\n%s", out)
	}
}

func TestRenderRoutingBlockedOnlyDefaultsDirect(t *testing.T) {
	cfg := &routingConf{
		Enabled:     true,
		Mode:        "blocked-only",
		Exits:       []exitConf{testExit()},
		DefaultMark: 0x11,
	}
	out := renderRouting(cfg)
	if !strings.Contains(out, "\n    ip saddr 10.66.0.0/16 meta mark set 0x2\n") {
		t.Errorf("в blocked-only неизвестное должно идти напрямую\n%s", out)
	}
	if strings.Contains(out, "\n    ip saddr 10.66.0.0/16 meta mark set 0x11\n") {
		t.Errorf("в blocked-only не должно быть финальной proxy-метки\n%s", out)
	}
}

func TestRenderRoutingAssignmentOnlyForProxyDestinations(t *testing.T) {
	cfg := &routingConf{
		Enabled:     true,
		Mode:        "blocked-only",
		Exits:       []exitConf{testExit()},
		DefaultMark: 0x11,
		Assignments: []assignmentConf{{IP: "10.66.1.7", Mark: 0x12}},
	}
	out := renderRouting(cfg)
	if !strings.Contains(out, "ip saddr 10.66.1.7 ip daddr @proxy4 meta mark set 0x12 return") {
		t.Errorf("закрепление должно применяться к proxy-адресам\n%s", out)
	}
	if strings.Contains(out, "ip saddr 10.66.1.7 meta mark set 0x12 return") {
		t.Errorf("в blocked-only нельзя красить весь трафик клиента в proxy\n%s", out)
	}
}

func TestRenderRoutingHostOutputIsDirect(t *testing.T) {
	cfg := &routingConf{Enabled: true, Mode: "ru-direct", Exits: []exitConf{testExit()}, DefaultMark: 0x11}
	out := renderRouting(cfg)
	idx := strings.Index(out, "chain vpn_out")
	if idx < 0 {
		t.Fatalf("нет chain vpn_out\n%s", out)
	}
	tail := out[idx:]
	if !strings.Contains(tail, "meta mark != 0 return") {
		t.Errorf("host output должен сохранять SO_MARK\n%s", tail)
	}
	if !strings.Contains(tail, "meta mark set 0x2 return") {
		t.Errorf("host output должен быть direct\n%s", tail)
	}
	if strings.Contains(tail, "@proxy4") || strings.Contains(tail, "@direct4") {
		t.Errorf("host output не должен зависеть от списков\n%s", tail)
	}
}

func TestRenderRoutingVPNSubnetFallback(t *testing.T) {
	cfg := &routingConf{
		Enabled:     true,
		Mode:        "blocked-only",
		Exits:       []exitConf{testExit()},
		DefaultMark: 0x11,
	}
	out := renderRouting(cfg)
	if !strings.Contains(out, "ip daddr 10.66.0.0/16 meta mark set 0x2 return") {
		t.Errorf("нет fallback-подсети VPN\n%s", out)
	}
}

func TestRenderRoutingCustomMark(t *testing.T) {
	cfg := &routingConf{
		Enabled:     true,
		Mode:        "blocked-only",
		Exits:       []exitConf{{LinkID: 3, Table: 883, Mark: 0x13}},
		DefaultMark: 0x13,
	}
	out := renderRouting(cfg)
	if !strings.Contains(out, "ip saddr 10.66.0.0/16 ip daddr @proxy4 meta mark set 0x13 return") {
		t.Errorf("proxy-метка должна следовать mark выхода\n%s", out)
	}
	if !strings.Contains(out, "ip saddr 10.66.0.0/16 ip daddr @direct4 meta mark set 0x2 return") {
		t.Errorf("direct-метка всегда 0x2\n%s", out)
	}
}
