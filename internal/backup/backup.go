// Package backup создаёт и читает зашифрованные резервные копии панели.
//
// Формат файла:
//
//	magic "VPNPANEL1" | версия (1 байт) | соль (16) | nonce (12) | AES-256-GCM(tar.gz)
//
// Ключ выводится Argon2id из пароля и соли. Внутри архива: база, CA, мастер-ключ
// и манифест с версиями (ТЗ §13).
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/argon2"

	_ "modernc.org/sqlite"
)

// Магия и версия формата.
var magic = []byte("VPNPANEL1")

// FormatVersion — версия контейнера резервной копии.
const FormatVersion byte = 1

// Параметры вывода ключа.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	keyLen       = 32
	saltLen      = 16
)

// Manifest — описание содержимого архива.
type Manifest struct {
	SchemaVersion int    `json:"schema_version"`
	PanelVersion  string `json:"panel_version"`
	CreatedAt     string `json:"created_at"`
	NodeCount     int    `json:"node_count"`
	ClientCount   int    `json:"client_count"`
	Hostname      string `json:"hostname,omitempty"`
}

// ErrBadPassword возвращается, если архив не расшифровывается.
var ErrBadPassword = errors.New("неверный пароль или архив повреждён")

// ErrFormat возвращается для чужого или повреждённого файла.
var ErrFormat = errors.New("файл не является резервной копией панели")

// Create собирает архив из каталога данных и базы.
//
// dataDir — каталог состояния панели (master.key, ca/), dbPath — путь к SQLite.
func Create(dataDir, dbPath string, manifest Manifest, password string, out io.Writer) error {
	manifest.CreatedAt = time.Now().UTC().Format(time.RFC3339)

	payload, err := buildPayload(dataDir, dbPath, manifest)
	if err != nil {
		return err
	}

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}

	header := make([]byte, 0, len(magic)+1+saltLen)
	header = append(header, magic...)
	header = append(header, FormatVersion)
	header = append(header, salt...)

	if _, err := out.Write(header); err != nil {
		return err
	}
	if _, err := out.Write(nonce); err != nil {
		return err
	}
	sealed := aead.Seal(nil, nonce, payload, header)
	_, err = out.Write(sealed)
	return err
}

// buildPayload упаковывает файлы в tar.gz.
func buildPayload(dataDir, dbPath string, manifest Manifest) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	add := func(name string, data []byte, mode int64) error {
		hdr := &tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: time.Now()}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	// Согласованная копия базы: VACUUM INTO во временный файл.
	// Каталог — внутри dataDir, а не os.TempDir(): в Docker /tmp часто
	// ограничен tmpfs, и копия БД больше лимита роняет бэкап.
	tmpDir, err := os.MkdirTemp(dataDir, ".backup-*")
	if err != nil {
		return nil, fmt.Errorf("временный каталог копии: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpDB := filepath.Join(tmpDir, "db.sqlite")

	dbCopy, err := copyDatabase(dbPath, tmpDB)
	if err != nil {
		return nil, fmt.Errorf("копия базы: %w", err)
	}
	if err := add("db.sqlite", dbCopy, 0o600); err != nil {
		return nil, err
	}

	for _, name := range []string{"master.key", filepath.Join("ca", "ca.crt"), filepath.Join("ca", "ca.key.enc")} {
		path := filepath.Join(dataDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if err := add(filepath.ToSlash(name), data, 0o600); err != nil {
			return nil, err
		}
	}

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := add("manifest.json", raw, 0o600); err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// copyDatabase делает согласованную копию SQLite.
//
// Используется VACUUM INTO через отдельное подключение драйвера.
func copyDatabase(src, dst string) ([]byte, error) {
	if err := vacuumInto(src, dst); err != nil {
		return nil, err
	}
	defer os.Remove(dst)
	return os.ReadFile(dst)
}

// Open расшифровывает архив и возвращает содержимое.
type Archive struct {
	Manifest Manifest
	Files    map[string][]byte
}

// Extract читает архив с диска.
func Extract(path, password string) (*Archive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ExtractFrom(f, password)
}

// ExtractFrom читает архив из потока.
func ExtractFrom(r io.Reader, password string) (*Archive, error) {
	head := make([]byte, len(magic)+1+saltLen)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, ErrFormat
	}
	if !bytes.Equal(head[:len(magic)], magic) {
		return nil, ErrFormat
	}
	if head[len(magic)] != FormatVersion {
		return nil, fmt.Errorf("неподдерживаемая версия архива: %d", head[len(magic)])
	}
	salt := head[len(magic)+1:]

	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, ErrFormat
	}
	sealed, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	payload, err := aead.Open(nil, nonce, sealed, head)
	if err != nil {
		return nil, ErrBadPassword
	}

	gz, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, ErrBadPassword
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	archive := &Archive{Files: map[string][]byte{}}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(tr, 512<<20))
		if err != nil {
			return nil, err
		}
		if hdr.Name == "manifest.json" {
			if err := json.Unmarshal(data, &archive.Manifest); err != nil {
				return nil, fmt.Errorf("манифест: %w", err)
			}
			continue
		}
		archive.Files[hdr.Name] = data
	}
	if _, ok := archive.Files["db.sqlite"]; !ok {
		return nil, fmt.Errorf("%w: в архиве нет базы", ErrFormat)
	}
	return archive, nil
}

// Checksum считает SHA-256 файла.
func Checksum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, keyLen)
}

// WriteHeaderVersion нужен для тестов формата.
func WriteHeaderVersion() byte { return FormatVersion }

// vacuumInto делает согласованную копию базы SQLite.
func vacuumInto(src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	_ = os.Remove(dst)
	if _, err := db.Exec("VACUUM INTO ?", dst); err != nil {
		return fmt.Errorf("VACUUM INTO: %w", err)
	}
	return nil
}
