// Package secret отвечает за мастер-ключ и шифрование секретов в покое.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MasterKeySize — длина мастер-ключа.
const MasterKeySize = 32

// ErrNoKey возвращается, когда мастер-ключ отсутствует.
var ErrNoKey = errors.New("мастер-ключ не найден")

// LoadMasterKey читает мастер-ключ из переменной окружения или из файла в каталоге данных.
// Если ключа нет и create == true, ключ генерируется и сохраняется с правами 0600.
func LoadMasterKey(dataDir, fromEnv string, create bool) ([]byte, error) {
	if strings.TrimSpace(fromEnv) != "" {
		key, err := decodeKey(fromEnv)
		if err != nil {
			return nil, fmt.Errorf("VPNPANEL_MASTER_KEY: %w", err)
		}
		return key, nil
	}
	path := filepath.Join(dataDir, "master.key")
	raw, err := os.ReadFile(path)
	if err == nil {
		key, derr := decodeKey(string(raw))
		if derr != nil {
			return nil, fmt.Errorf("%s: %w", path, derr)
		}
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("чтение мастер-ключа: %w", err)
	}
	if !create {
		return nil, ErrNoKey
	}
	key := make([]byte, MasterKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	if err := writeFileAtomic(path, []byte(encoded), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if hexKey, herr := hex.DecodeString(s); herr == nil {
			key, err = hexKey, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("ключ должен быть в base64 или hex: %w", err)
	}
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("длина ключа %d байт, нужна %d", len(key), MasterKeySize)
	}
	return key, nil
}

// Derive выводит подключ для конкретного назначения (HKDF-SHA256, RFC 5869).
func Derive(master []byte, purpose string, n int) []byte {
	const salt = "vpnpanel/v1"
	mac := hmac.New(sha256.New, []byte(salt))
	mac.Write(master)
	prk := mac.Sum(nil)

	out := make([]byte, 0, n)
	var prev []byte
	for counter := byte(1); len(out) < n; counter++ {
		mac = hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write([]byte(purpose))
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// Box шифрует и расшифровывает короткие секреты алгоритмом AES-256-GCM.
type Box struct {
	aead cipher.AEAD
}

// NewBox создаёт Box для указанного назначения.
func NewBox(master []byte, purpose string) (*Box, error) {
	key := Derive(master, purpose, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal шифрует данные, возвращая nonce||ciphertext||tag.
func (b *Box) Seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, nil), nil
}

// Open расшифровывает данные, полученные из Seal.
func (b *Box) Open(sealed []byte) ([]byte, error) {
	ns := b.aead.NonceSize()
	if len(sealed) < ns+b.aead.Overhead() {
		return nil, errors.New("секрет повреждён: слишком короткий")
	}
	plain, err := b.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return nil, fmt.Errorf("секрет не расшифровывается: %w", err)
	}
	return plain, nil
}

// Token генерирует случайный токен в base64url без паддинга.
func Token(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken возвращает SHA-256 токена в hex — для хранения токенов в базе.
func HashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// Equal сравнивает строки за постоянное время.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// WriteFileAtomic — экспорт для других пакетов (install, bootstrap).
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomic(path, data, perm)
}
