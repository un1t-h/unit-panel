package store

import (
	"context"
	"database/sql"
	"errors"
)

// AuditEntry — запись журнала аудита.
type AuditEntry struct {
	ID        int64
	At        int64
	Actor     string
	Action    string
	Target    string
	Result    string
	Details   string
	IP        string
	UserAgent string
}

// AddAudit пишет запись в журнал аудита.
func (s *Store) AddAudit(ctx context.Context, e AuditEntry) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log
		(at, actor, action, target, result, details, ip, user_agent) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		now(), e.Actor, e.Action, e.Target, e.Result, e.Details, e.IP, e.UserAgent)
	return err
}

// ListAudit возвращает записи аудита от новых к старым.
func (s *Store) ListAudit(ctx context.Context, limit, offset int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, actor, action, target, result, details, ip, user_agent
		FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &e.Result,
			&e.Details, &e.IP, &e.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CountAudit возвращает общее число записей.
func (s *Store) CountAudit(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&n)
	return n, err
}

// Event — событие инфраструктуры (задел под уведомления).
type Event struct {
	ID             int64
	At             int64
	Type           string
	Severity       string
	NodeID         sql.NullInt64
	Message        string
	Details        string
	AcknowledgedAt sql.NullInt64
}

// AddEvent добавляет событие.
func (s *Store) AddEvent(ctx context.Context, typ, severity, message, details string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO event(at, type, severity, message, details)
		VALUES(?, ?, ?, ?, ?)`, now(), typ, severity, message, details)
	return err
}

// ListEvents возвращает последние события.
func (s *Store) ListEvents(ctx context.Context, limit int) ([]Event, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, at, type, severity, node_id, message, details, acknowledged_at
		FROM event ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.At, &e.Type, &e.Severity, &e.NodeID,
			&e.Message, &e.Details, &e.AcknowledgedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordAttempt сохраняет попытку входа.
func (s *Store) RecordAttempt(ctx context.Context, ip string, ok bool) error {
	v := 0
	if ok {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO login_attempt(ip, at, ok) VALUES(?, ?, ?)`, ip, now(), v)
	return err
}

// FailuresSince считает неудачные попытки с указанного момента.
func (s *Store) FailuresSince(ctx context.Context, ip string, since int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM login_attempt WHERE ip = ? AND at >= ? AND ok = 0`, ip, since).Scan(&n)
	return n, err
}

// LastFailureAt возвращает время последней неудачи для IP (0 — не было).
func (s *Store) LastFailureAt(ctx context.Context, ip string) (int64, error) {
	var at sql.NullInt64
	err := s.db.QueryRowContext(ctx,
		`SELECT MAX(at) FROM login_attempt WHERE ip = ? AND ok = 0`, ip).Scan(&at)
	if err != nil {
		return 0, err
	}
	if !at.Valid {
		return 0, nil
	}
	return at.Int64, nil
}

// PurgeLoginAttempts чистит старые записи попыток.
func (s *Store) PurgeLoginAttempts(ctx context.Context, olderThan int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_attempt WHERE at < ?`, olderThan)
	return err
}

// Setting возвращает значение настройки.
func (s *Store) Setting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM setting WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetSetting сохраняет настройку.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO setting(key, value, updated_at) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, now())
	return err
}

// AllSettings возвращает все настройки.
func (s *Store) AllSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM setting`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SaveBackup фиксирует созданную резервную копию.
func (s *Store) SaveBackup(ctx context.Context, name string, size int64, sha, status, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO backup(created_at, path, size_bytes, sha256, status, error)
		VALUES(?, ?, ?, ?, ?, ?)`, now(), name, size, sha, status, errMsg)
	return err
}
