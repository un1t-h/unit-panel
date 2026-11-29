package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Admin — единственный администратор панели.
type Admin struct {
	Username          string
	PasswordHash      string
	TOTPSecret        []byte // зашифрован мастер-ключом
	TOTPCreatedAt     int64
	RecoveryCodesLeft int
	CreatedAt         int64
	UpdatedAt         int64
}

// HasAdmin сообщает, создан ли администратор.
func (s *Store) HasAdmin(ctx context.Context) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_user`).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// Admin возвращает администратора.
func (s *Store) Admin(ctx context.Context) (*Admin, error) {
	row := s.db.QueryRowContext(ctx, `SELECT username, password_hash, totp_secret, totp_created_at,
		recovery_codes_left, created_at, updated_at FROM admin_user WHERE id = 1`)
	var a Admin
	if err := row.Scan(&a.Username, &a.PasswordHash, &a.TOTPSecret, &a.TOTPCreatedAt,
		&a.RecoveryCodesLeft, &a.CreatedAt, &a.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

// CreateAdmin создаёт администратора вместе с хэшами кодов восстановления в одной транзакции.
func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash string, totpSecret []byte, recoveryHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_user
		(id, username, password_hash, totp_secret, totp_created_at, recovery_codes_left, created_at, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
		username, passwordHash, totpSecret, ts, len(recoveryHashes), ts, ts); err != nil {
		return fmt.Errorf("создание администратора: %w", err)
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_code(code_hash, created_at) VALUES(?, ?)`, h, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdatePassword меняет хэш пароля администратора.
func (s *Store) UpdatePassword(ctx context.Context, passwordHash string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE admin_user SET password_hash = ?, updated_at = ? WHERE id = 1`, passwordHash, now())
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplaceRecoveryCodes заменяет набор кодов восстановления.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, hashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_code`); err != nil {
		return err
	}
	ts := now()
	for _, h := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_code(code_hash, created_at) VALUES(?, ?)`, h, ts); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE admin_user SET recovery_codes_left = ?, updated_at = ? WHERE id = 1`,
		len(hashes), ts); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeRecoveryCode помечает код использованным. Возвращает true при успехе.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, hash string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE recovery_code SET used_at = ? WHERE code_hash = ? AND used_at IS NULL`, now(), hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE admin_user SET recovery_codes_left = recovery_codes_left - 1, updated_at = ? WHERE id = 1`,
		now()); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// RemainingRecoveryCodes считает неиспользованные коды.
func (s *Store) RemainingRecoveryCodes(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM recovery_code WHERE used_at IS NULL`).Scan(&n)
	return n, err
}

// UpdateTOTPAndRecovery заменяет секрет TOTP и все коды восстановления одной транзакцией.
func (s *Store) UpdateTOTPAndRecovery(ctx context.Context, totpSecret []byte, recoveryHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := now()
	if _, err := tx.ExecContext(ctx, `UPDATE admin_user
		SET totp_secret = ?, totp_created_at = ?, recovery_codes_left = ?, updated_at = ?
		WHERE id = 1`, totpSecret, ts, len(recoveryHashes), ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_code`); err != nil {
		return err
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_code(code_hash, created_at) VALUES(?, ?)`, h, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}
