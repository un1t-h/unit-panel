package panel

import "testing"

func TestIsExternalAddress(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"138.124.117.21", true},
		{"203.0.113.10", true},
		{"192.168.0.143", false},
		{"10.0.0.5", false},
		{"172.16.4.2", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"[::1]", false},
		{"169.254.1.1", false},
		{"vpn.example.com", true},
	}
	for _, c := range cases {
		if got := isExternalAddress(c.addr); got != c.want {
			t.Errorf("isExternalAddress(%q) = %v, ожидалось %v", c.addr, got, c.want)
		}
	}
}

func TestAgentURLUsesPublicAddrForExternalNodes(t *testing.T) {
	p := &Panel{agentListen: "0.0.0.0:8444"}
	p.cfg.Published = "192.168.0.143:8443-8444"
	p.cfg.PublicAddr = "37.195.137.23:8444"

	if got, want := p.agentURLFor("192.168.0.10"), "https://192.168.0.143:8444"; got != want {
		t.Errorf("локальный узел: %q, ожидалось %q", got, want)
	}
	if got, want := p.agentURLFor("138.124.117.21"), "https://37.195.137.23:8444"; got != want {
		t.Errorf("внешний узел: %q, ожидалось %q", got, want)
	}

	p.cfg.PublicAddr = ""
	if got, want := p.agentURLFor("138.124.117.21"), "https://192.168.0.143:8444"; got != want {
		t.Errorf("без публичного адреса: %q, ожидалось %q", got, want)
	}
}
