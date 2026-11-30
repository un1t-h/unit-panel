package store

import (
	"context"
	"database/sql"
	"errors"
)

// Состояния звена.
const (
	LinkPending = "pending"
	LinkActive  = "active"
	LinkFailed  = "failed"
)

// Link — звено между двумя узлами по TrustTunnel.
type Link struct {
	ID          int64
	Name        string
	EntryNodeID int64
	ExitNodeID  int64
	Port        int
	Username    string
	Password    []byte // зашифровано мастер-ключом
	State       string
	CreatedAt   int64
	UpdatedAt   int64
}

// Chain — упорядоченная цепочка звеньев от входного узла к выходному.
type Chain struct {
	ID          int64
	Name        string
	EntryNodeID int64
	ExitNodeID  int64
	Mode        string // ru-direct | blocked-only
	OnFailure   string // fail-closed | fail-open
	// BackupChainID — цепочка, на которую переключаемся при обрыве (NULL — нет резерва).
	BackupChainID sql.NullInt64
	CreatedAt     int64
	UpdatedAt     int64
	LinkIDs       []int64
}

// Режимы маршрутизации и поведения при обрыве (ТЗ §8, §9).
const (
	ModeRUDirect    = "ru-direct"
	ModeBlockedOnly = "blocked-only"
	FailClosed      = "fail-closed"
	FailOpen        = "fail-open"
)

// CreateLink создаёт звено.
func (s *Store) CreateLink(ctx context.Context, l Link) (*Link, error) {
	ts := now()
	if l.State == "" {
		l.State = LinkPending
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO link
		(name, entry_node_id, exit_node_id, port, username, password, state, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.Name, l.EntryNodeID, l.ExitNodeID, l.Port, l.Username, l.Password, l.State, ts, ts)
	if err != nil {
		if isUnique(err) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.Link(ctx, id)
}

const linkColumns = `SELECT id, name, entry_node_id, exit_node_id, port, username,
	COALESCE(password, X''), state, created_at, updated_at FROM link`

func scanLink(row rowScanner) (*Link, error) {
	var l Link
	err := row.Scan(&l.ID, &l.Name, &l.EntryNodeID, &l.ExitNodeID, &l.Port, &l.Username,
		&l.Password, &l.State, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &l, nil
}

// Link возвращает звено.
func (s *Store) Link(ctx context.Context, id int64) (*Link, error) {
	return scanLink(s.db.QueryRowContext(ctx, linkColumns+` WHERE id = ?`, id))
}

// Links перечисляет звенья.
func (s *Store) Links(ctx context.Context) ([]Link, error) {
	rows, err := s.db.QueryContext(ctx, linkColumns+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// LinkByPair ищет звено между узлами.
func (s *Store) LinkByPair(ctx context.Context, entryID, exitID int64) (*Link, error) {
	return scanLink(s.db.QueryRowContext(ctx,
		linkColumns+` WHERE entry_node_id = ? AND exit_node_id = ? ORDER BY id LIMIT 1`, entryID, exitID))
}

// SetLinkState меняет состояние звена.
func (s *Store) SetLinkState(ctx context.Context, id int64, state string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE link SET state = ?, updated_at = ? WHERE id = ?`, state, now(), id)
	return err
}

// DeleteLink удаляет звено вместе с привязками к цепочкам.
func (s *Store) DeleteLink(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM link WHERE id = ?`, id)
	return err
}

// CreateChain создаёт цепочку.
func (s *Store) CreateChain(ctx context.Context, c Chain) (*Chain, error) {
	ts := now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var backup any
	if c.BackupChainID.Valid {
		backup = c.BackupChainID.Int64
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO chain
		(name, entry_node_id, exit_node_id, mode, on_failure, backup_chain_id, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, c.EntryNodeID, c.ExitNodeID, c.Mode, c.OnFailure, backup, ts, ts)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	for i, linkID := range c.LinkIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO chain_link(chain_id, link_id, position) VALUES(?, ?, ?)`, id, linkID, i); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.Chain(ctx, id)
}

// Chain возвращает цепочку со списком звеньев.
func (s *Store) Chain(ctx context.Context, id int64) (*Chain, error) {
	var c Chain
	err := s.db.QueryRowContext(ctx, `SELECT id, name, entry_node_id, exit_node_id, mode, on_failure,
		backup_chain_id, created_at, updated_at FROM chain WHERE id = ?`, id).
		Scan(&c.ID, &c.Name, &c.EntryNodeID, &c.ExitNodeID, &c.Mode, &c.OnFailure,
			&c.BackupChainID, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT link_id FROM chain_link WHERE chain_id = ? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var l int64
		if err := rows.Scan(&l); err != nil {
			return nil, err
		}
		c.LinkIDs = append(c.LinkIDs, l)
	}
	return &c, rows.Err()
}

// Chains перечисляет цепочки.
func (s *Store) Chains(ctx context.Context) ([]Chain, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM chain ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Chain, 0, len(ids))
	for _, id := range ids {
		c, err := s.Chain(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, nil
}

// UpdateChain сохраняет режим, поведение при обрыве и резервную цепочку.
func (s *Store) UpdateChain(ctx context.Context, c Chain) error {
	var backup any
	if c.BackupChainID.Valid {
		backup = c.BackupChainID.Int64
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE chain SET mode = ?, on_failure = ?, backup_chain_id = ?, updated_at = ? WHERE id = ?`,
		c.Mode, c.OnFailure, backup, now(), c.ID)
	return err
}

// ActiveChain возвращает цепочку, включённую для входного узла после переключения.
func (s *Store) ActiveChain(ctx context.Context, entryNodeID int64) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`SELECT chain_id FROM chain_active WHERE entry_node_id = ?`, entryNodeID).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return id, nil
}

// SetActiveChain запоминает переключение на резервную цепочку.
func (s *Store) SetActiveChain(ctx context.Context, entryNodeID, chainID int64, reason string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO chain_active(entry_node_id, chain_id, since, reason)
		VALUES(?, ?, ?, ?)
		ON CONFLICT(entry_node_id) DO UPDATE SET chain_id = excluded.chain_id,
			since = excluded.since, reason = excluded.reason`,
		entryNodeID, chainID, now(), reason)
	return err
}

// ClearActiveChain возвращает входной узел на основную цепочку.
func (s *Store) ClearActiveChain(ctx context.Context, entryNodeID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM chain_active WHERE entry_node_id = ?`, entryNodeID)
	return err
}

// DeleteChain удаляет цепочку.
func (s *Store) DeleteChain(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM chain WHERE id = ?`, id)
	return err
}

// LinksByNode возвращает звенья, затрагивающие узел.
func (s *Store) LinksByNode(ctx context.Context, nodeID int64) ([]Link, error) {
	rows, err := s.db.QueryContext(ctx, linkColumns+` WHERE entry_node_id = ? OR exit_node_id = ?`,
		nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Link
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}
