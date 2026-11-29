package store

import (
	"context"
	"database/sql"
	"errors"
)

// Session — сессия администратора.
type Session struct {
	ID         string
	CSRF       string
	CreatedAt  int64
	LastSeenAt int64
	ExpiresAt  int64
	IP         string
	UserAgent  string
}

// CreateSession сохраняет сессию.
func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO session
		(id, csrf, created_at, last_seen_at, expires_at, ip, user_agent)
		VALUES(?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.CSRF, sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt, sess.IP, sess.UserAgent)
	return err
}

// SessionByID возвращает живую сессию.
func (s *Store) SessionByID(ctx context.Context, id string) (*Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, csrf, created_at, last_seen_at, expires_at, ip, user_agent
		FROM session WHERE id = ? AND expires_at > ?`, id, now())
	var sess Session
	if err := row.Scan(&sess.ID, &sess.CSRF, &sess.CreatedAt, &sess.LastSeenAt,
		&sess.ExpiresAt, &sess.IP, &sess.UserAgent); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &sess, nil
}

// TouchSession обновляет время активности.
func (s *Store) TouchSession(ctx context.Context, id string, at int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE session SET last_seen_at = ? WHERE id = ?`, at, id)
	return err
}

// DeleteSession удаляет сессию.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM session WHERE id = ?`, id)
	return err
}

// ListSessions возвращает активные сессии, сначала свежие.
func (s *Store) ListSessions(ctx context.Context) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, csrf, created_at, last_seen_at, expires_at, ip, user_agent
		FROM session WHERE expires_at > ? ORDER BY last_seen_at DESC`, now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.CSRF, &sess.CreatedAt, &sess.LastSeenAt,
			&sess.ExpiresAt, &sess.IP, &sess.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// DeleteOtherSessions завершает все сессии, кроме указанной.
func (s *Store) DeleteOtherSessions(ctx context.Context, keep string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM session WHERE id <> ?`, keep)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeExpiredSessions удаляет просроченные сессии.
func (s *Store) PurgeExpiredSessions(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM session WHERE expires_at <= ?`, now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
