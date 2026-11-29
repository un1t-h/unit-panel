// Package ca — внутренний центр сертификации панели.
//
// Один CA выпускает: сертификат mTLS-слушателя агентов, сертификаты агентов
// (по CSR) и, начиная с этапа 4, сертификаты звеньев TrustTunnel.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"vpnpanel/internal/secret"
)

// CA — удостоверяющий центр панели.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

// LoadOrCreate читает CA из каталога или создаёт новый (10 лет).
// Приватный ключ хранится зашифрованным мастер-ключом.
func LoadOrCreate(dir string, box *secret.Box) (*CA, error) {
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key.enc")

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)

	switch {
	case certErr == nil && keyErr == nil:
		return parse(certPEM, keyPEM, box)
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return generate(dir, box)
	default:
		return nil, fmt.Errorf("CA повреждён: cert=%v key=%v", certErr, keyErr)
	}
}

// NewFromPEM собирает CA из PEM-сертификата и ключа (для бэкапа и тестов).
func NewFromPEM(certPEM, keyPEM []byte) (*CA, error) {
	return parse(certPEM, keyPEM, nil)
}

func parse(certPEM, sealedKey []byte, box *secret.Box) (*CA, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("сертификат CA не в PEM-формате")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	keyDER := sealedKey
	if box != nil {
		// Файл на диске зашифрован.
		if keyDER, err = box.Open(sealedKey); err != nil {
			return nil, err
		}
	}
	key, err := x509.ParseECPrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, pem: certPEM}, nil
}

func generate(dir string, box *secret.Box) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "VPN Panel CA", Organization: []string{"vpnpanel"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	sealed, err := box.Seal(keyDER)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := secret.WriteFileAtomic(filepath.Join(dir, "ca.key.enc"), sealed, 0o600); err != nil {
		return nil, err
	}
	if err := secret.WriteFileAtomic(filepath.Join(dir, "ca.crt"), certPEM, 0o644); err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, pem: certPEM}, nil
}

// PEM возвращает сертификат CA в PEM (его раздаём агентам и узлам).
func (c *CA) PEM() []byte { return c.pem }

// Certificate возвращает сертификат CA.
func (c *CA) Certificate() *x509.Certificate { return c.cert }

// Leaf — выпущенный сертификат.
type Leaf struct {
	PEM      []byte
	KeyPEM   []byte
	Serial   string
	NotAfter time.Time
}

// IssueServer выпускает сертификат сервера (mTLS-слушатель агентов, TLS звеньев).
func (c *CA) IssueServer(cn string, ips []net.IP, dns []string, ttl time.Duration) (*Leaf, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl, err := c.newLeaf(cn, ttl)
	if err != nil {
		return nil, err
	}
	tmpl.IPAddresses = dedupIPs(ips)
	tmpl.DNSNames = dns
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	return c.sign(tmpl, &key.PublicKey, key)
}

// IssueClientFromCSR выпускает клиентский сертификат по CSR агента.
// SAN фиксируется панелью (`node:<id>`), а не берётся из запроса.
func (c *CA) IssueClientFromCSR(csrPEM []byte, nodeID int64, ttl time.Duration) (*Leaf, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("ожидался CSR в PEM-формате")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("CSR не разбирается: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("подпись CSR неверна: %w", err)
	}
	tmpl, err := c.newLeaf(fmt.Sprintf("node:%d", nodeID), ttl)
	if err != nil {
		return nil, err
	}
	tmpl.DNSNames = []string{fmt.Sprintf("node-%d.agent.vpnpanel", nodeID)}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	return c.sign(tmpl, csr.PublicKey, nil)
}

func (c *CA) newLeaf(cn string, ttl time.Duration) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"vpnpanel"}},
		NotBefore:             time.Now().Add(-10 * time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}, nil
}

func (c *CA) sign(tmpl *x509.Certificate, pub any, key *ecdsa.PrivateKey) (*Leaf, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leaf := &Leaf{
		PEM:      certPEM,
		Serial:   SerialHex(tmpl.SerialNumber),
		NotAfter: tmpl.NotAfter,
	}
	if key != nil {
		// PKCS#8 («PRIVATE KEY») понимают и Go, и rustls (TrustTunnel).
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		leaf.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	return leaf, nil
}

// SerialHex приводит серийный номер к каноническому hex-виду.
func SerialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	b := n.Bytes()
	if len(b) == 0 {
		return "00"
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return hex.EncodeToString(b)
}

// FingerprintSHA256 — отпечаток сертификата в привычном виде ab:cd:...
func FingerprintSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = hex.EncodeToString([]byte{b})
	}
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ":"
		}
		out += p
	}
	return out
}

func dedupIPs(ips []net.IP) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	for _, ip := range ips {
		if ip == nil || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip)
	}
	return out
}
