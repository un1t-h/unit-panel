package auth

import (
	"strings"
	"testing"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("СложныйПароль123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("неожиданный формат: %s", hash)
	}
	ok, err := VerifyPassword("СложныйПароль123", hash)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("верный пароль не прошёл проверку")
	}
	ok, err = VerifyPassword("СложныйПароль124", hash)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("неверный пароль прошёл проверку")
	}
}

func TestPasswordHashSalt(t *testing.T) {
	a, err := HashPassword("ОдинаковыйПароль1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := HashPassword("ОдинаковыйПароль1")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("хэши одного пароля не должны совпадать (соль)")
	}
}

func TestVerifyPasswordBroken(t *testing.T) {
	for _, bad := range []string{"", "not-a-hash", "$argon2i$v=19$m=1,t=1,p=1$aaaa$bbbb", "$argon2id$v=99$m=1,t=1,p=1$aaaa$bbbb"} {
		if _, err := VerifyPassword("x", bad); err == nil {
			t.Errorf("ожидалась ошибка для %q", bad)
		}
	}
}

func TestCheckPasswordPolicy(t *testing.T) {
	cases := []struct {
		pass string
		user string
		ok   bool
	}{
		{"Коротк1", "admin", false},
		{"Восемь1а", "admin", true},
		{"беззаглавных1букв", "admin", false},
		{"ПАРОЛЬБЕЗНИЖНЕГО1РЕГИСТРА", "admin", false},
		{"ПарольБезЦифрыВсеСтрочные", "admin", false},
		{"ПарольСодержитAdmin1", "admin", false},
		{"ПримерПароля2026", "admin", true},
		{"passwordPassword1", "admin", false},
	}
	for _, c := range cases {
		err := CheckPasswordPolicy(c.pass, c.user)
		if c.ok && err != nil {
			t.Errorf("%q должен быть принят: %v", c.pass, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%q должен быть отклонён", c.pass)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := RecoveryCodes(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 {
		t.Fatalf("получено %d кодов", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 14 {
			t.Errorf("код %q неверной длины", c)
		}
		norm := NormalizeRecoveryCode(c)
		if len(norm) != 12 {
			t.Errorf("нормализованный код %q неверной длины", norm)
		}
		if seen[norm] {
			t.Errorf("повторяющийся код %q", c)
		}
		seen[norm] = true
		if strings.ContainsAny(norm, "ilo01") {
			t.Errorf("код %q содержит похожие символы", c)
		}
	}
	if NormalizeRecoveryCode("ABCD-EFGH-JKMN") != "abcdefghjkmn" {
		t.Error("нормализация кода работает неверно")
	}
}
