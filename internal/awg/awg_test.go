package awg

import (
	"strings"
	"testing"
)

func TestKeyPairDeterministic(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if len(kp.Private) == 0 || len(kp.Public) == 0 {
		t.Fatal("пустые ключи")
	}
	again, err := KeyPairFromPrivate(kp.Private)
	if err != nil {
		t.Fatal(err)
	}
	if again.Public != kp.Public {
		t.Fatalf("публичный ключ не восстанавливается: %s != %s", again.Public, kp.Public)
	}
}

func TestKeyPairKnownVector(t *testing.T) {
	// wg genkey | wg pubkey — проверяем на фиксированном приватном ключе.
	const priv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	const wantPub = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=" // сверено с wg pubkey
	kp, err := KeyPairFromPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	if kp.Public != wantPub {
		t.Fatalf("публичный ключ %s, ожидался %s", kp.Public, wantPub)
	}
}

func TestGenerateObfuscationDeterministic(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	a, err := GenerateObfuscation(seed, ProfileCompat)
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateObfuscation(seed, ProfileCompat)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("параметры должны быть детерминированными")
	}
	c, _ := GenerateObfuscation(seed, ProfileAWG3)
	if a == c {
		t.Fatal("профили должны различаться")
	}
	if _, err := GenerateObfuscation([]byte("short"), ProfileCompat); err == nil {
		t.Fatal("короткий seed должен отклоняться")
	}
}

func TestObfuscationBounds(t *testing.T) {
	seed := []byte("0123456789abcdef0123456789abcdef")
	for i := 0; i < 200; i++ {
		o, err := GenerateObfuscation(seed, ProfileAWG3)
		if err != nil {
			t.Fatal(err)
		}
		if o.Jc < 4 || o.Jc > 12 {
			t.Fatalf("Jc=%d вне диапазона", o.Jc)
		}
		if o.Jmin >= o.Jmax {
			t.Fatalf("Jmin=%d >= Jmax=%d", o.Jmin, o.Jmax)
		}
		if o.Jmax > 1180 {
			t.Fatalf("Jmax=%d слишком велик для MTU 1280", o.Jmax)
		}
		if o.S1 < 12 || o.S2 < 12 {
			t.Fatalf("S1/S2=%d/%d должны быть ≥12 при HeaderProtectionKey", o.S1, o.S2)
		}
		if o.HeaderProtectionKey == "" {
			t.Fatal("в профиле awg3 должен быть HeaderProtectionKey")
		}
		// Диапазоны заголовков не пересекаются и упорядочены.
		if !(o.H1 < o.H2 && o.H2 < o.H3 && o.H3 < o.H4) {
			t.Fatalf("заголовки не упорядочены: %s %s %s %s", o.H1, o.H2, o.H3, o.H4)
		}
		break
	}
}

func TestServerConfig(t *testing.T) {
	iface := Interface{
		PrivateKey: "PRIV", PublicKey: "PUB", Address: "10.66.0.1/24",
		ListenPort: 51820, MTU: 1280,
		Obfuscation: Obfuscation{Jc: 5, Jmin: 50, Jmax: 100, S1: 20, S2: 20,
			H1: "100-200", H2: "300-400", H3: "500-600", H4: "700-800"},
	}
	peers := []Peer{
		{PublicKey: "BBB", PresharedKey: "PSK2", AllowedIPs: []string{"10.66.0.3/32"}, Name: "second"},
		{PublicKey: "AAA", AllowedIPs: []string{"10.66.0.2/32"}, Name: "first"},
	}
	cfg := ServerConfig(iface, peers, "10.66.0.0/24")
	for _, want := range []string{
		"Address = 10.66.0.1/24", "ListenPort = 51820", "PrivateKey = PRIV",
		"MTU = 1280", "Jc = 5", "H4 = 700-800", "PublicKey = AAA", "PresharedKey = PSK2",
		"AllowedIPs = 10.66.0.2/32", "MASQUERADE",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("в конфиге нет %q\n%s", want, cfg)
		}
	}
	if strings.Index(cfg, "PublicKey = AAA") > strings.Index(cfg, "PublicKey = BBB") {
		t.Error("пиры должны быть отсортированы по ключу")
	}
	// Повторный рендер не меняет результат.
	if ServerConfig(iface, peers, "10.66.0.0/24") != cfg {
		t.Error("конфиг нестабилен")
	}
}

func TestClientConfig(t *testing.T) {
	cfg := ClientConfig{
		PrivateKey: "CPRIV", Address: "10.66.0.2/32", DNS: []string{"10.66.0.1", "1.1.1.1"},
		MTU: 1280, ServerPublic: "SPUB", PresharedKey: "PSK", Endpoint: "203.0.113.10:51820",
		Obfuscation: Obfuscation{Jc: 5, Jmin: 50, Jmax: 100, S1: 20, S2: 20,
			H1: "100-200", H2: "300-400", H3: "500-600", H4: "700-800"},
	}
	out := cfg.Render()
	for _, want := range []string{
		"[Interface]", "Address = 10.66.0.2/32", "DNS = 10.66.0.1, 1.1.1.1",
		"PrivateKey = CPRIV", "MTU = 1280", "[Peer]", "PublicKey = SPUB",
		"PresharedKey = PSK", "AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = 203.0.113.10:51820", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("в клиентском конфиге нет %q\n%s", want, out)
		}
	}
}

func TestParseDump(t *testing.T) {
	out := "privkey\tpubkey\t51820\toff\n" +
		"peer1\t(none)\t1.2.3.4:5555\t10.66.0.2/32\t1700000000\t1024\t2048\t25\n" +
		"peer2\tpsk\t(none)\t10.66.0.3/32\t0\t0\t0\toff\n"
	peers := ParseDump(out)
	if len(peers) != 2 {
		t.Fatalf("ожидалось 2 пира, получено %d", len(peers))
	}
	if peers[0].PublicKey != "peer1" || peers[0].RxBytes != 1024 || peers[0].TxBytes != 2048 {
		t.Fatalf("неверный разбор: %+v", peers[0])
	}
	if peers[0].LastHandshake != 1700000000 || peers[0].Keepalive != 25 {
		t.Fatalf("неверное рукопожатие/keepalive: %+v", peers[0])
	}
	if peers[1].PresharedKey != "psk" || peers[1].Endpoint != "" {
		t.Fatalf("неверно разобраны пустые поля: %+v", peers[1])
	}
}
