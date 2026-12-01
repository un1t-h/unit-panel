package panel

import (
	"testing"

	"vpnpanel/internal/config"
	"vpnpanel/internal/store"
)

func TestClientHost(t *testing.T) {
	panel := &Panel{cfg: config.Config{PublicAddr: "37.195.137.23:8444"}}

	cases := []struct {
		name string
		node store.Node
		want string
	}{
		{
			name: "домашний узел подставляет публичный адрес панели",
			node: store.Node{Address: "192.168.0.143"},
			want: "37.195.137.23",
		},
		{
			name: "внешний узел использует свой адрес",
			node: store.Node{Address: "138.124.117.21"},
			want: "138.124.117.21",
		},
		{
			name: "явный адрес важнее автоматического",
			node: store.Node{Address: "192.168.0.143", PublicAddress: "vpn.example.com"},
			want: "vpn.example.com",
		},
	}

	for _, c := range cases {
		if got := panel.clientHost(&c.node); got != c.want {
			t.Errorf("%s: получено %q, ожидалось %q", c.name, got, c.want)
		}
	}

	// Без публичного адреса панели оставляем адрес узла как есть.
	plain := &Panel{}
	if got := plain.clientHost(&store.Node{Address: "192.168.0.143"}); got != "192.168.0.143" {
		t.Errorf("без публичного адреса: %q", got)
	}
}

func TestShareExhausted(t *testing.T) {
	cases := []struct {
		max, uses int
		want      bool
	}{
		{0, 999, false}, // без лимита
		{1, 0, false},
		{1, 1, true},
		{2, 3, true},
	}
	for _, c := range cases {
		if got := shareExhausted(&store.ShareLink{MaxUses: c.max, Uses: c.uses}); got != c.want {
			t.Errorf("max=%d uses=%d: got %v, want %v", c.max, c.uses, got, c.want)
		}
	}
	if shareExhausted(nil) {
		t.Error("nil-ссылка не должна считаться исчерпанной")
	}
}
