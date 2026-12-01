package panel

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestSelfSignedCoversAddressAndHosts(t *testing.T) {
	certPEM, keyPEM, err := selfSigned("192.168.0.10:8443", []string{"panel.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("192.168.0.10"); err != nil {
		t.Fatalf("IP из listen не попал в SAN: %v", err)
	}
	if err := leaf.VerifyHostname("panel.example.com"); err != nil {
		t.Fatalf("дополнительный host не попал в SAN: %v", err)
	}
	if err := leaf.VerifyHostname("other.example.com"); err == nil {
		t.Fatal("чужой host не должен покрываться сертификатом")
	}
}
