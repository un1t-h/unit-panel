// Package awg — генерация ключей, параметров обфускации и конфигураций AmneziaWG.
package awg

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Профили обфускации (ADR-008).
const (
	// ProfileCompat — базовый набор, совместимый со старыми клиентами.
	ProfileCompat = "compat"
	// ProfileAWG3 — расширенный набор AmneziaWG 3.x.
	ProfileAWG3 = "awg3"
)

// KeyPair — пара ключей WireGuard/AmneziaWG.
type KeyPair struct {
	Private string
	Public  string
}

// GenerateKeyPair создаёт ключи X25519 в base64 (как wg genkey / wg pubkey).
func GenerateKeyPair() (KeyPair, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return KeyPair{}, err
	}
	return keyPairFromPrivate(priv)
}

// KeyPairFromPrivate восстанавливает пару по приватному ключу (base64).
func KeyPairFromPrivate(privBase64 string) (KeyPair, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privBase64))
	if err != nil {
		return KeyPair{}, fmt.Errorf("приватный ключ не в base64: %w", err)
	}
	if len(raw) != 32 {
		return KeyPair{}, fmt.Errorf("длина приватного ключа %d, нужна 32", len(raw))
	}
	return keyPairFromPrivate(raw)
}

func keyPairFromPrivate(priv []byte) (KeyPair, error) {
	// Клэмпинг как в WireGuard (cr.yp.to/ecdh).
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		Private: base64.StdEncoding.EncodeToString(priv),
		Public:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// GeneratePSK создаёт общий ключ (preshared key).
func GeneratePSK() (string, error) {
	psk := make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(psk), nil
}

// Obfuscation — параметры обфускации AmneziaWG.
type Obfuscation struct {
	Jc                     int
	Jmin                   int
	Jmax                   int
	S1                     int
	S2                     int
	S3                     int
	S4                     int
	H1                     string
	H2                     string
	H3                     string
	H4                     string
	I1                     string
	I2                     string
	I3                     string
	I4                     string
	I5                     string
	HeaderProtectionKey    string
	ContentPaddingAddition string
	RekeyAfterTime         string
	RekeyTimeout           string
	RejectAfterTime        string
	KeepaliveTimeout       string
	MaxHandshakeAttempts   string
	RandomTrailers         bool
	DisableCookies         bool
}

// Lines возвращает параметры в виде строк конфига [Interface].
func (o Obfuscation) Lines() []string {
	out := []string{
		fmt.Sprintf("Jc = %d", o.Jc),
		fmt.Sprintf("Jmin = %d", o.Jmin),
		fmt.Sprintf("Jmax = %d", o.Jmax),
		fmt.Sprintf("S1 = %d", o.S1),
		fmt.Sprintf("S2 = %d", o.S2),
	}
	if o.S3 > 0 {
		out = append(out, fmt.Sprintf("S3 = %d", o.S3))
	}
	if o.S4 > 0 {
		out = append(out, fmt.Sprintf("S4 = %d", o.S4))
	}
	out = append(out, "H1 = "+o.H1, "H2 = "+o.H2, "H3 = "+o.H3, "H4 = "+o.H4)
	for i, v := range []string{o.I1, o.I2, o.I3, o.I4, o.I5} {
		if strings.TrimSpace(v) != "" {
			out = append(out, fmt.Sprintf("I%d = %s", i+1, v))
		}
	}
	if o.HeaderProtectionKey != "" {
		out = append(out, "HeaderProtectionKey = "+o.HeaderProtectionKey)
	}
	if o.ContentPaddingAddition != "" {
		out = append(out, "ContentPaddingAddition = "+o.ContentPaddingAddition)
	}
	if o.RekeyAfterTime != "" {
		out = append(out, "RekeyAfterTime = "+o.RekeyAfterTime)
	}
	if o.RekeyTimeout != "" {
		out = append(out, "RekeyTimeout = "+o.RekeyTimeout)
	}
	if o.RejectAfterTime != "" {
		out = append(out, "RejectAfterTime = "+o.RejectAfterTime)
	}
	if o.KeepaliveTimeout != "" {
		out = append(out, "KeepaliveTimeout = "+o.KeepaliveTimeout)
	}
	if o.MaxHandshakeAttempts != "" {
		out = append(out, "MaxHandshakeAttempts = "+o.MaxHandshakeAttempts)
	}
	if o.RandomTrailers {
		out = append(out, "RandomTrailers = true")
	}
	if o.DisableCookies {
		out = append(out, "DisableCookies = true")
	}
	return out
}

// GenerateObfuscation детерминированно строит параметры по seed и профилю.
//
// Один и тот же seed и профиль всегда дают одинаковый результат: конфигурация
// воспроизводима после восстановления из резервной копии (ADR-008).
func GenerateObfuscation(seed []byte, profile string) (Obfuscation, error) {
	if len(seed) < 16 {
		return Obfuscation{}, fmt.Errorf("seed слишком короткий")
	}
	r := newRand(seed)
	o := Obfuscation{
		Jc:   4 + r.intn(9),    // 4..12
		Jmin: 40 + r.intn(120), // 40..159
		S1:   15 + r.intn(120), // 15..134
		S2:   15 + r.intn(120), // 15..134
	}
	o.Jmax = o.Jmin + 50 + r.intn(400) // < 1280-100
	if o.Jmax > 1180 {
		o.Jmax = 1180
	}
	if o.Jmax <= o.Jmin {
		o.Jmax = o.Jmin + 60
	}

	// Заголовки: четыре непересекающихся диапазона в верхней половине uint32.
	base := 0x10000000 + r.intn(0x40000000)
	width := 1000 + r.intn(9000)
	h := make([]string, 4)
	for i := 0; i < 4; i++ {
		start := base + i*(width+5000)
		h[i] = fmt.Sprintf("%d-%d", start, start+width)
	}
	o.H1, o.H2, o.H3, o.H4 = h[0], h[1], h[2], h[3]

	// I1–I5: сигнатурные пакеты перед рукопожатием.
	o.I1 = fmt.Sprintf("<b 0x%08x><r %d>", 0x45000000+r.intn(0x1000), 8+r.intn(56))
	o.I2 = fmt.Sprintf("<r %d><t>", 24+r.intn(64))
	o.I3 = fmt.Sprintf("<b 0x16030100><rd %d>", 40+r.intn(120))
	o.I4 = ""
	o.I5 = ""

	if profile == ProfileAWG3 {
		o.S3 = 24 + r.intn(72)
		o.S4 = 24 + r.intn(72)
		// HeaderProtectionKey требует S1..S4 >= 12.
		if o.S1 < 12 {
			o.S1 = 12
		}
		if o.S2 < 12 {
			o.S2 = 12
		}
		key, err := GeneratePSK()
		if err != nil {
			return Obfuscation{}, err
		}
		o.HeaderProtectionKey = key
		o.ContentPaddingAddition = fmt.Sprintf("%d-%d", 20+r.intn(80), 100+r.intn(300))
		o.RekeyAfterTime = fmt.Sprintf("%d-%d", 110, 130)
		o.RekeyTimeout = "5"
		o.RejectAfterTime = "180"
		o.KeepaliveTimeout = "10"
		o.MaxHandshakeAttempts = "18"
		o.RandomTrailers = true
		o.DisableCookies = true
	}
	return o, nil
}

// Interface — серверная часть туннеля.
type Interface struct {
	PrivateKey string
	PublicKey  string
	Address    string // 10.66.0.1/24
	ListenPort int
	MTU        int
	Obfuscation
}

// Peer — клиентский пир на сервере.
type Peer struct {
	PublicKey    string
	PresharedKey string
	AllowedIPs   []string
	Name         string
}

// ServerConfig рендерит конфигурацию интерфейса сервера.
func ServerConfig(iface Interface, peers []Peer, subnet string) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", iface.Address)
	fmt.Fprintf(&b, "ListenPort = %d\n", iface.ListenPort)
	fmt.Fprintf(&b, "PrivateKey = %s\n", iface.PrivateKey)
	if iface.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", iface.MTU)
	}
	for _, line := range iface.Obfuscation.Lines() {
		b.WriteString(line + "\n")
	}
	// NAT и разрешение пересылки — только для своей подсети, отдельными правилами.
	fmt.Fprintf(&b,
		"PostUp = iptables -t nat -A POSTROUTING -s %s -m comment --comment vpnpanel -j MASQUERADE; "+
			"iptables -I FORWARD -i %%i -j ACCEPT; iptables -I FORWARD -o %%i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
		subnet)
	fmt.Fprintf(&b,
		"PostDown = iptables -t nat -D POSTROUTING -s %s -m comment --comment vpnpanel -j MASQUERADE; "+
			"iptables -D FORWARD -i %%i -j ACCEPT; iptables -D FORWARD -o %%i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
		subnet)

	// Стабильный порядок пиров: конфиг не меняется от перестановок.
	sorted := append([]Peer(nil), peers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].PublicKey < sorted[j].PublicKey })

	for _, p := range sorted {
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "# %s\n", p.Name)
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(p.AllowedIPs, ", "))
	}
	return b.String()
}

// ClientConfig рендерит конфигурацию клиента (формат приложения Amnezia).
type ClientConfig struct {
	PrivateKey   string
	Address      string // 10.66.0.5/32
	DNS          []string
	MTU          int
	ServerPublic string
	PresharedKey string
	Endpoint     string // 203.0.113.10:51820
	Keepalive    int
	AllowedIPs   []string
	Obfuscation  Obfuscation
}

// Render собирает текст .conf.
func (c ClientConfig) Render() string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", c.Address)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	fmt.Fprintf(&b, "PrivateKey = %s\n", c.PrivateKey)
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	for _, line := range c.Obfuscation.Lines() {
		b.WriteString(line + "\n")
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerPublic)
	if c.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	}
	allowed := c.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
	fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	keepalive := c.Keepalive
	if keepalive == 0 {
		keepalive = 25
	}
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)
	return b.String()
}

// rng — детерминированный генератор на HMAC-SHA256(seed, counter).
type rng struct {
	seed    []byte
	counter uint32
	buf     []byte
	pos     int
}

func newRand(seed []byte) *rng {
	return &rng{seed: seed}
}

func (r *rng) next() byte {
	if r.pos >= len(r.buf) {
		mac := hmac.New(sha256.New, r.seed)
		var c [4]byte
		c[0] = byte(r.counter >> 24)
		c[1] = byte(r.counter >> 16)
		c[2] = byte(r.counter >> 8)
		c[3] = byte(r.counter)
		mac.Write(c[:])
		r.buf = mac.Sum(nil)
		r.pos = 0
		r.counter++
	}
	v := r.buf[r.pos]
	r.pos++
	return v
}

func (r *rng) intn(n int) int {
	if n <= 0 {
		return 0
	}
	v := 0
	for i := 0; i < 4; i++ {
		v = v<<8 | int(r.next())
	}
	if v < 0 {
		v = -v
	}
	return v % n
}
