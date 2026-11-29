// Package store — доступ к базе SQLite и миграции схемы.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite" // драйвер SQLite без cgo
)

// Store — обёртка над пулом соединений.
type Store struct {
	db   *sql.DB
	path string
}

// ErrNotFound возвращается, когда запись отсутствует.
var ErrNotFound = errors.New("не найдено")

// Open открывает базу, включает WAL и применяет миграции.
func Open(ctx context.Context, path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("каталог базы: %w", err)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("открытие базы: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(time.Hour)

	s := &Store{db: db, path: path}
	if err := s.pragma(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) pragma(ctx context.Context) error {
	stmts := []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=NORMAL",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return nil
}

// DB даёт доступ к *sql.DB для транзакций и служебных запросов.
func (s *Store) DB() *sql.DB { return s.db }

// Path возвращает путь к файлу базы.
func (s *Store) Path() string { return s.path }

// Close закрывает соединение.
func (s *Store) Close() error { return s.db.Close() }

// Checkpoint выполняет WAL checkpoint (перед копированием базы).
func (s *Store) Checkpoint(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

// backupTo делает согласованную копию базы через VACUUM INTO.
func (s *Store) BackupTo(ctx context.Context, dest string) error {
	_ = os.Remove(dest)
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		return fmt.Errorf("копия базы: %w", err)
	}
	return nil
}

func now() int64 { return time.Now().Unix() }

// TimeFromUnix переводит секунды в time.Time.
func TimeFromUnix(v int64) time.Time { return time.Unix(v, 0).UTC() }
