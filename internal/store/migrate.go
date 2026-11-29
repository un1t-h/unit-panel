package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
)

// migration — одна версия схемы. Применяется в транзакции, откат при ошибке гарантирован.
type migration struct {
	version int
	name    string
	stmts   []string
}

// migrations — упорядоченный список. Новые версии добавляются в конец, старые не меняются.
var migrations = []migration{
	{
		version: 1,
		name:    "auth, audit, events, settings",
		stmts: []string{
			`CREATE TABLE admin_user (
				id                 INTEGER PRIMARY KEY CHECK (id = 1),
				username           TEXT    NOT NULL UNIQUE,
				password_hash      TEXT    NOT NULL,
				totp_secret        BLOB    NOT NULL,
				totp_created_at    INTEGER NOT NULL,
				recovery_codes_left INTEGER NOT NULL DEFAULT 0,
				created_at         INTEGER NOT NULL,
				updated_at         INTEGER NOT NULL
			)`,
			`CREATE TABLE recovery_code (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				code_hash  TEXT    NOT NULL,
				used_at    INTEGER,
				created_at INTEGER NOT NULL
			)`,
			`CREATE TABLE session (
				id           TEXT    PRIMARY KEY,
				csrf         TEXT    NOT NULL,
				created_at   INTEGER NOT NULL,
				last_seen_at INTEGER NOT NULL,
				expires_at   INTEGER NOT NULL,
				ip           TEXT    NOT NULL DEFAULT '',
				user_agent   TEXT    NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX session_expires ON session(expires_at)`,
			`CREATE TABLE login_attempt (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ip TEXT    NOT NULL DEFAULT '',
				at INTEGER NOT NULL,
				ok INTEGER NOT NULL
			)`,
			`CREATE INDEX login_attempt_ip_at ON login_attempt(ip, at)`,
			`CREATE TABLE audit_log (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				at         INTEGER NOT NULL,
				actor      TEXT    NOT NULL,
				action     TEXT    NOT NULL,
				target     TEXT    NOT NULL DEFAULT '',
				result     TEXT    NOT NULL,
				details    TEXT    NOT NULL DEFAULT '',
				ip         TEXT    NOT NULL DEFAULT '',
				user_agent TEXT    NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX audit_log_at ON audit_log(at DESC)`,
			`CREATE TABLE event (
				id              INTEGER PRIMARY KEY AUTOINCREMENT,
				at              INTEGER NOT NULL,
				type            TEXT    NOT NULL,
				severity        TEXT    NOT NULL,
				node_id         INTEGER,
				message         TEXT    NOT NULL,
				details         TEXT    NOT NULL DEFAULT '',
				acknowledged_at INTEGER
			)`,
			`CREATE INDEX event_at ON event(at DESC)`,
			`CREATE TABLE setting (
				key        TEXT PRIMARY KEY,
				value      TEXT    NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE backup (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				created_at INTEGER NOT NULL,
				path       TEXT    NOT NULL,
				size_bytes INTEGER NOT NULL,
				sha256     TEXT    NOT NULL,
				status     TEXT    NOT NULL,
				error      TEXT    NOT NULL DEFAULT ''
			)`,
		},
	},
}

// SchemaVersion возвращает версию, которую ожидает бинарник.
func SchemaVersion() int { return migrations[len(migrations)-1].version }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("таблица миграций: %w", err)
	}

	applied, err := s.appliedVersions(ctx)
	if err != nil {
		return err
	}

	pending := make([]migration, 0, len(migrations))
	for _, m := range migrations {
		if !applied[m.version] {
			pending = append(pending, m)
		}
	}
	sort.Slice(pending, func(i, j int) bool { return pending[i].version < pending[j].version })

	for _, m := range pending {
		if err := s.applyMigration(ctx, m); err != nil {
			return fmt.Errorf("миграция %d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

func (s *Store) appliedVersions(ctx context.Context) (map[int]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := map[int]bool{}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		applied[v] = true
	}
	return applied, rows.Err()
}

func (s *Store) applyMigration(ctx context.Context, m migration) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	for _, stmt := range m.stmts {
		if _, err = tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	var exists int
	if err = tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, m.version, now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MigrateVersion возвращает применённую версию схемы (для проверок и экспорта).
func (s *Store) MigrateVersion(ctx context.Context) (int, error) {
	var v sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&v)
	if err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	return int(v.Int64), nil
}
