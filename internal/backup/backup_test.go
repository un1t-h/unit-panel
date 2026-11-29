package backup

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func makeData(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "master.key"), []byte("MASTER-KEY-CONTENT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca", "ca.crt"), []byte("CA-CERT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca", "ca.key.enc"), []byte("CA-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(dir, "vpnpanel.db")
	return dir, dbPath
}

func TestCreateAndExtract(t *testing.T) {
	dir, dbPath := makeData(t)
	// Для VACUUM INTO нужна настоящая база.
	if err := createRealDB(dbPath); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	manifest := Manifest{SchemaVersion: 6, PanelVersion: "0.1.0", NodeCount: 1, ClientCount: 2}
	if err := Create(dir, dbPath, manifest, "секрет-пароль", &buf); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("архив пуст")
	}

	archive, err := ExtractFrom(bytes.NewReader(buf.Bytes()), "секрет-пароль")
	if err != nil {
		t.Fatalf("ExtractFrom: %v", err)
	}
	if archive.Manifest.SchemaVersion != 6 || archive.Manifest.ClientCount != 2 {
		t.Fatalf("манифест не восстановлен: %+v", archive.Manifest)
	}
	if string(archive.Files["master.key"]) != "MASTER-KEY-CONTENT" {
		t.Fatal("мастер-ключ не в архиве")
	}
	if string(archive.Files["ca/ca.key.enc"]) != "CA-KEY" {
		t.Fatal("ключ CA не в архиве")
	}
	if len(archive.Files["db.sqlite"]) == 0 {
		t.Fatal("база не в архиве")
	}
}

func TestWrongPassword(t *testing.T) {
	dir, dbPath := makeData(t)
	if err := createRealDB(dbPath); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Create(dir, dbPath, Manifest{SchemaVersion: 1}, "правильный", &buf); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractFrom(bytes.NewReader(buf.Bytes()), "неправильный"); err != ErrBadPassword {
		t.Fatalf("ожидалась ErrBadPassword, получено %v", err)
	}
}

func TestForeignFile(t *testing.T) {
	_, err := ExtractFrom(bytes.NewReader([]byte("совсем не архив")), "x")
	if err != ErrFormat {
		t.Fatalf("ожидалась ErrFormat, получено %v", err)
	}
}

func TestTruncatedArchive(t *testing.T) {
	dir, dbPath := makeData(t)
	if err := createRealDB(dbPath); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Create(dir, dbPath, Manifest{SchemaVersion: 1}, "пароль", &buf); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	truncated := data[:len(data)-10]
	if _, err := ExtractFrom(bytes.NewReader(truncated), "пароль"); err == nil {
		t.Fatal("обрезанный архив должен отклоняться")
	}
}

func TestChecksum(t *testing.T) {
	dir, dbPath := makeData(t)
	if err := createRealDB(dbPath); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Create(dir, dbPath, Manifest{SchemaVersion: 1}, "p", &buf); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "backup.vpb")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum1, err := Checksum(path)
	if err != nil || len(sum1) != 64 {
		t.Fatalf("Checksum: %q, %v", sum1, err)
	}
	sum2, _ := Checksum(path)
	if sum1 != sum2 {
		t.Fatal("контрольная сумма нестабильна")
	}
}

// createRealDB создаёт минимальную настоящую SQLite-базу для VACUUM INTO.
func createRealDB(path string) error {
	db, err := openSQLite(path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS t(v INTEGER)"); err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO t(v) VALUES(42)")
	return err
}

// openSQLite открывает базу для тестов через драйвер modernc.
func openSQLite(path string) (*sql.DB, error) {
	return sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
}
