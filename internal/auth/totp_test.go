package auth

import (
	"testing"
	"time"
)

// Векторы из RFC 6238 (приложение B), секрет "12345678901234567890".
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestTOTP_RFC6238(t *testing.T) {
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, c := range cases {
		got, err := TOTP(rfcSecret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("TOTP(%d): %v", c.unix, err)
		}
		if got != c.want {
			t.Errorf("TOTP(%d) = %s, ожидался %s", c.unix, got, c.want)
		}
	}
}

func TestVerifyTOTP_Window(t *testing.T) {
	at := time.Unix(1700000000, 0)
	code, err := TOTP(rfcSecret, at)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(rfcSecret, code, at, 1) {
		t.Fatal("текущий код должен приниматься")
	}
	if !VerifyTOTP(rfcSecret, code, at.Add(30*time.Second), 1) {
		t.Fatal("код предыдущего шага должен приниматься при skew=1")
	}
	if VerifyTOTP(rfcSecret, code, at.Add(5*time.Minute), 1) {
		t.Fatal("устаревший код не должен приниматься")
	}
	if VerifyTOTP(rfcSecret, "000000", at, 1) && code != "000000" {
		t.Fatal("случайный код не должен приниматься")
	}
	if VerifyTOTP(rfcSecret, "12345", at, 1) {
		t.Fatal("код неверной длины не должен приниматься")
	}
}

func TestGenerateTOTPSecret(t *testing.T) {
	a, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("секреты должны различаться")
	}
	if _, err := TOTP(a, time.Now()); err != nil {
		t.Fatalf("сгенерированный секрет непригоден: %v", err)
	}
}

func TestTOTPURL(t *testing.T) {
	url := TOTPURL("VPN Panel", "admin", "ABCDEFGH")
	if !contains(url, "otpauth://totp/VPN%20Panel:admin?") {
		t.Errorf("неожиданный префикс ссылки: %s", url)
	}
	if !contains(url, "secret=ABCDEFGH") || !contains(url, "issuer=VPN%20Panel") {
		t.Errorf("в ссылке нет секрета или издателя: %s", url)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
