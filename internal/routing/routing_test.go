package routing

import (
	"net"
	"testing"
)

func buildEngine(mode string) *Engine {
	e := NewEngine(mode)
	e.TLDs = []string{".ru", ".рф", ".su"}
	e.DirectRanges.AddCIDR("5.8.0.0/16")
	e.DirectRanges.AddCIDR("77.88.0.0/16")
	e.DirectRanges.Build()
	e.ProxyRanges.AddCIDR("104.16.0.0/13")
	e.ProxyRanges.Build()
	e.DirectDomains.Add("yandex.ru")
	e.ProxyDomains.Add("youtube.com")
	e.ManualProxyDomains.Add("example.org")
	e.ManualDirectDomains.Add("blocked.example")
	e.ManualDirectRanges.AddCIDR("104.16.5.5/32")
	e.ManualDirectRanges.Build()
	return e
}

func TestDecideDomainModes(t *testing.T) {
	e := buildEngine(ModeBlockedOnly)

	cases := []struct {
		domain string
		want   string
	}{
		{"youtube.com", Proxy},      // список заблокированных
		{"www.youtube.com", Proxy},  // поддомен
		{"yandex.ru", Direct},       // список «напрямую»
		{"sberbank.ru", Direct},     // зона .ru
		{"example.org", Proxy},      // ручное правило
		{"example.com", Direct},     // неизвестное → напрямую
		{"blocked.example", Direct}, // ручное «напрямую» приоритетнее
	}
	for _, c := range cases {
		if got := e.DecideDomain(c.domain); got != c.want {
			t.Errorf("blocked-only: %s → %s, ожидалось %s", c.domain, got, c.want)
		}
	}

	ru := buildEngine(ModeRUDirect)
	if got := ru.DecideDomain("example.com"); got != Proxy {
		t.Errorf("ru-direct: неизвестный домен должен идти через цепочку, получено %s", got)
	}
	if got := ru.DecideDomain("shop.ru"); got != Direct {
		t.Errorf("ru-direct: .ru должен идти напрямую, получено %s", got)
	}
	if got := ru.DecideDomain("example.org"); got != Proxy {
		t.Errorf("ru-direct: ручное правило proxy, получено %s", got)
	}
}

func TestDecideIP(t *testing.T) {
	e := buildEngine(ModeRUDirect)

	cases := []struct {
		ip   string
		want string
	}{
		{"5.8.1.1", Direct},     // RU-подсеть
		{"77.88.55.88", Direct}, // RU-подсеть
		{"1.1.1.1", Proxy},      // неизвестный → через цепочку
		{"104.16.5.5", Direct},  // ручное правило «напрямую» приоритетнее подсети
		{"104.16.6.6", Proxy},   // подсеть заблокированных
	}
	for _, c := range cases {
		if got := e.DecideIP(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("ru-direct: %s → %s, ожидалось %s", c.ip, got, c.want)
		}
	}

	b := buildEngine(ModeBlockedOnly)
	if got := b.DecideIP(net.ParseIP("1.1.1.1")); got != Direct {
		t.Errorf("blocked-only: неизвестный IP должен идти напрямую, получено %s", got)
	}
	if got := b.DecideIP(net.ParseIP("104.16.0.1")); got != Proxy {
		t.Errorf("blocked-only: заблокированная подсеть, получено %s", got)
	}
}

func TestRangesMergeAndLookup(t *testing.T) {
	r := NewRanges()
	r.AddCIDR("10.0.0.0/24")
	r.AddCIDR("10.0.1.0/24")
	r.AddCIDR("192.168.0.0/16")
	r.Build()
	if r.Len() != 2 {
		t.Fatalf("диапазоны должны слипнуться: %d", r.Len())
	}
	for _, ip := range []string{"10.0.0.1", "10.0.1.255", "192.168.100.7"} {
		if !r.Contains(net.ParseIP(ip)) {
			t.Errorf("%s должен попадать в диапазоны", ip)
		}
	}
	for _, ip := range []string{"10.0.2.1", "192.169.0.1", "8.8.8.8"} {
		if r.Contains(net.ParseIP(ip)) {
			t.Errorf("%s не должен попадать в диапазоны", ip)
		}
	}
}

func TestRangesBoundaries(t *testing.T) {
	r := NewRanges()
	r.AddCIDR("0.0.0.0/0")
	r.Build()
	if !r.Contains(net.ParseIP("255.255.255.255")) || !r.Contains(net.ParseIP("1.2.3.4")) {
		t.Fatal("0.0.0.0/0 должен покрывать весь IPv4")
	}
	single := NewRanges()
	single.AddCIDR("203.0.113.7")
	single.Build()
	if !single.Contains(net.ParseIP("203.0.113.7")) || single.Contains(net.ParseIP("203.0.113.8")) {
		t.Fatal("одиночный адрес обрабатывается неверно")
	}
}

func TestDomainsSuffix(t *testing.T) {
	d := NewDomains()
	d.Add("example.com")
	if !d.Has("example.com") || !d.Has("a.b.example.com") {
		t.Fatal("должен матчиться домен и поддомены")
	}
	if d.Has("notexample.com") {
		t.Fatal("посторонний домен матчиться не должен")
	}
	if d.Has("com") {
		t.Fatal("родительская зона не должна матчиться, если её нет в списке")
	}
}

func TestDefaultActions(t *testing.T) {
	if (&Engine{Mode: ModeRUDirect}).defaultAction() != Proxy {
		t.Fatal("ru-direct: по умолчанию через цепочку")
	}
	if (&Engine{Mode: ModeBlockedOnly}).defaultAction() != Direct {
		t.Fatal("blocked-only: по умолчанию напрямую")
	}
}
