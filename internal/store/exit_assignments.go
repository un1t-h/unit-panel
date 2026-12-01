package store

import (
	"context"
	"database/sql"
	"errors"
)

// ClientExit — закрепление профиля клиента за конкретным выходным звеном.
type ClientExit struct {
	ProfileID  int64
	LinkID     int64
	AssignedAt int64
	Reason     string
	Manual     bool
}

// ExitHealth — последний результат проверки выходного звена.
type ExitHealth struct {
	LinkID       int64
	RTTMs        int
	DownloadKbps int
	UploadKbps   int
	CPUPercent   float64
	Load1        float64
	CheckedAt    int64
	Error        string
}

const clientExitColumns = `SELECT profile_id, link_id, assigned_at, reason, manual FROM client_exit`

func scanClientExit(row rowScanner) (*ClientExit, error) {
	var ce ClientExit
	var manual int
	err := row.Scan(&ce.ProfileID, &ce.LinkID, &ce.AssignedAt, &ce.Reason, &manual)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	ce.Manual = manual == 1
	return &ce, nil
}

// ClientExit возвращает закрепление профиля.
func (s *Store) ClientExit(ctx context.Context, profileID int64) (*ClientExit, error) {
	return scanClientExit(s.db.QueryRowContext(ctx, clientExitColumns+` WHERE profile_id = ?`, profileID))
}

// ClientExits перечисляет все закрепления.
func (s *Store) ClientExits(ctx context.Context) ([]ClientExit, error) {
	rows, err := s.db.QueryContext(ctx, clientExitColumns+` ORDER BY link_id, profile_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientExit
	for rows.Next() {
		ce, err := scanClientExit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ce)
	}
	return out, rows.Err()
}

// ClientExitsByLink перечисляет закрепления за звеном.
func (s *Store) ClientExitsByLink(ctx context.Context, linkID int64) ([]ClientExit, error) {
	rows, err := s.db.QueryContext(ctx, clientExitColumns+` WHERE link_id = ? ORDER BY profile_id`, linkID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientExit
	for rows.Next() {
		ce, err := scanClientExit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *ce)
	}
	return out, rows.Err()
}

// SetClientExit создаёт или обновляет закрепление профиля за звеном.
func (s *Store) SetClientExit(ctx context.Context, ce ClientExit) error {
	if ce.AssignedAt == 0 {
		ce.AssignedAt = now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO client_exit(profile_id, link_id, assigned_at, reason, manual)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(profile_id) DO UPDATE SET link_id = excluded.link_id,
			assigned_at = excluded.assigned_at, reason = excluded.reason, manual = excluded.manual`,
		ce.ProfileID, ce.LinkID, ce.AssignedAt, ce.Reason, boolInt(ce.Manual))
	return err
}

// ClearClientExit снимает закрепление профиля.
func (s *Store) ClearClientExit(ctx context.Context, profileID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM client_exit WHERE profile_id = ?`, profileID)
	return err
}

// ExitHealth возвращает последнюю проверку звена.
func (s *Store) ExitHealth(ctx context.Context, linkID int64) (*ExitHealth, error) {
	var h ExitHealth
	err := s.db.QueryRowContext(ctx, `SELECT link_id, rtt_ms, download_kbps, upload_kbps,
		cpu_percent, load1, checked_at, error FROM exit_health WHERE link_id = ?`, linkID).
		Scan(&h.LinkID, &h.RTTMs, &h.DownloadKbps, &h.UploadKbps, &h.CPUPercent,
			&h.Load1, &h.CheckedAt, &h.Error)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &h, nil
}

// ExitHealthAll перечисляет проверки всех звеньев.
func (s *Store) ExitHealthAll(ctx context.Context) ([]ExitHealth, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT link_id, rtt_ms, download_kbps, upload_kbps,
		cpu_percent, load1, checked_at, error FROM exit_health ORDER BY link_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExitHealth
	for rows.Next() {
		var h ExitHealth
		if err := rows.Scan(&h.LinkID, &h.RTTMs, &h.DownloadKbps, &h.UploadKbps,
			&h.CPUPercent, &h.Load1, &h.CheckedAt, &h.Error); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// UpsertExitHealth сохраняет результат проверки звена.
func (s *Store) UpsertExitHealth(ctx context.Context, h ExitHealth) error {
	if h.CheckedAt == 0 {
		h.CheckedAt = now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO exit_health(link_id, rtt_ms, download_kbps, upload_kbps,
		cpu_percent, load1, checked_at, error) VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(link_id) DO UPDATE SET rtt_ms = excluded.rtt_ms,
			download_kbps = excluded.download_kbps, upload_kbps = excluded.upload_kbps,
			cpu_percent = excluded.cpu_percent, load1 = excluded.load1,
			checked_at = excluded.checked_at, error = excluded.error`,
		h.LinkID, h.RTTMs, h.DownloadKbps, h.UploadKbps, h.CPUPercent, h.Load1, h.CheckedAt, h.Error)
	return err
}

// ExitSample — точка истории проверки выхода.
type ExitSample struct {
	LinkID       int64
	At           int64
	RTTMs        int
	DownloadKbps int
	CPUPercent   float64
	Load1        float64
}

// AddExitSample сохраняет точку истории выхода.
func (s *Store) AddExitSample(ctx context.Context, sample ExitSample) error {
	if sample.At == 0 {
		sample.At = now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO exit_sample
		(link_id, at, rtt_ms, download_kbps, cpu_percent, load1) VALUES(?, ?, ?, ?, ?, ?)`,
		sample.LinkID, sample.At, sample.RTTMs, sample.DownloadKbps, sample.CPUPercent, sample.Load1)
	return err
}

// ExitSamples возвращает историю всех выходов за интервал.
func (s *Store) ExitSamples(ctx context.Context, from, to int64) ([]ExitSample, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT link_id, at, rtt_ms, download_kbps,
		cpu_percent, load1 FROM exit_sample WHERE at BETWEEN ? AND ?
		ORDER BY link_id, at`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExitSample
	for rows.Next() {
		var sample ExitSample
		if err := rows.Scan(&sample.LinkID, &sample.At, &sample.RTTMs, &sample.DownloadKbps,
			&sample.CPUPercent, &sample.Load1); err != nil {
			return nil, err
		}
		out = append(out, sample)
	}
	return out, rows.Err()
}

// PurgeExitSamples удаляет историю старше указанного времени.
func (s *Store) PurgeExitSamples(ctx context.Context, olderThan int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM exit_sample WHERE at < ?`, olderThan)
	return err
}
