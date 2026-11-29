// Package auth реализует пароли (Argon2id) и TOTP.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"crypto/hmac"
	"crypto/sha1"
)

// Параметры Argon2id. Подобраны так, чтобы один хэш занимал ~50 мс на скромном VPS.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // КиБ
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// ErrBadHash означает, что сохранённый хэш повреждён или имеет неизвестный формат.
var ErrBadHash = errors.New("некорректный формат хэша пароля")

// TOTP-параметры (RFC 6238).
const (
	totpPeriod = 30
	totpDigits = 6
)

// b32 — base32 без паддинга, как требует otpauth.
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret создаёт секрет TOTP (160 бит) в base32.
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return b32.EncodeToString(buf), nil
}

// TOTP вычисляет код для указанного момента.
func TOTP(secret string, at time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / totpPeriod)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < totpDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, code%mod), nil
}

// VerifyTOTP проверяет код с допуском ±skew шагов (по умолчанию ±1 = ±30 с).
func VerifyTOTP(secret, code string, at time.Time, skew int) bool {
	code = strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(code) != totpDigits {
		return false
	}
	for i := -skew; i <= skew; i++ {
		want, err := TOTP(secret, at.Add(time.Duration(i*totpPeriod)*time.Second))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// TOTPURL формирует otpauth://-ссылку для приложения-аутентификатора.
func TOTPURL(issuer, account, secret string) string {
	label := escape(issuer) + ":" + escape(account)
	return "otpauth://totp/" + label +
		"?secret=" + secret +
		"&issuer=" + escape(issuer) +
		fmt.Sprintf("&algorithm=SHA1&digits=%d&period=%d", totpDigits, totpPeriod)
}

func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '.', r == '_', r == '~':
			b.WriteRune(r)
		case r == ' ':
			b.WriteString("%20")
		default:
			for _, c := range []byte(string(r)) {
				fmt.Fprintf(&b, "%%%02X", c)
			}
		}
	}
	return b.String()
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(secret, " ", ""), "-", ""))
	key, err := b32.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("некорректный секрет TOTP: %w", err)
	}
	if len(key) < 10 {
		return nil, errors.New("секрет TOTP слишком короткий")
	}
	return key, nil
}
