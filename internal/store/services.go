package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Типы сервисов.
const (
	ServiceAWG      = "awg"
	ServiceTTServer = "tt-server"
	ServiceTTClient = "tt-client"
)

// Service — сервис на узле (контейнер, которым управляет панель).
type Service struct {
	ID          int64
	NodeID      int64
	Type        string
	Name        string
	Port        int
	Proto       string
	Subnet      string
	MTU         int
	Obfuscation string
	Secret      []byte // зашифровано мастер-ключом
	Config      json.RawMessage
	State       string
	Container   string
	UpdatedAt   int64
	CreatedAt   int64
}

// CreateService добавляет сервис.
func (s *Store) CreateService(ctx context.Context, svc Service) (*Service, error) {
	if len(svc.Config) == 0 {
		svc.Config = json.RawMessage(`{}`)
	}
	ts := now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO service
		(node_id, type, name, port, proto, subnet, mtu, obfuscation, secret, config, state, container, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		svc.NodeID, svc.Type, svc.Name, svc.Port, svc.Proto, svc.Subnet, svc.MTU,
		svc.Obfuscation, svc.Secret, string(svc.Config), svc.State, svc.Container, ts, ts)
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
	return s.Service(ctx, id)
}

const serviceColumns = `SELECT id, node_id, type, name, port, proto, subnet, mtu, obfuscation,
	COALESCE(secret, X''), COALESCE(config, '{}'), state, container, created_at, updated_at FROM service`

func scanService(row rowScanner) (*Service, error) {
	var svc Service
	var config []byte
	err := row.Scan(&svc.ID, &svc.NodeID, &svc.Type, &svc.Name, &svc.Port, &svc.Proto,
		&svc.Subnet, &svc.MTU, &svc.Obfuscation, &svc.Secret, &config, &svc.State,
		&svc.Container, &svc.CreatedAt, &svc.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	svc.Config = json.RawMessage(config)
	return &svc, nil
}

// Service возвращает сервис по идентификатору.
func (s *Store) Service(ctx context.Context, id int64) (*Service, error) {
	return scanService(s.db.QueryRowContext(ctx, serviceColumns+` WHERE id = ?`, id))
}

// NodeService ищет сервис узла по имени.
func (s *Store) NodeService(ctx context.Context, nodeID int64, name string) (*Service, error) {
	return scanService(s.db.QueryRowContext(ctx, serviceColumns+` WHERE node_id = ? AND name = ?`, nodeID, name))
}

// NodeServices перечисляет сервисы узла.
func (s *Store) NodeServices(ctx context.Context, nodeID int64) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, serviceColumns+` WHERE node_id = ? ORDER BY id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *svc)
	}
	return out, rows.Err()
}

// AllServices перечисляет сервисы всех узлов.
func (s *Store) AllServices(ctx context.Context) ([]Service, error) {
	rows, err := s.db.QueryContext(ctx, serviceColumns+` ORDER BY node_id, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Service
	for rows.Next() {
		svc, err := scanService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *svc)
	}
	return out, rows.Err()
}

// UpdateService сохраняет изменяемые поля.
func (s *Store) UpdateService(ctx context.Context, svc Service) error {
	if len(svc.Config) == 0 {
		svc.Config = json.RawMessage(`{}`)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE service SET port = ?, subnet = ?, mtu = ?, obfuscation = ?,
		secret = ?, config = ?, state = ?, container = ?, updated_at = ? WHERE id = ?`,
		svc.Port, svc.Subnet, svc.MTU, svc.Obfuscation, svc.Secret, string(svc.Config),
		svc.State, svc.Container, now(), svc.ID)
	return err
}

// SetServiceState меняет состояние сервиса и имя контейнера.
func (s *Store) SetServiceState(ctx context.Context, id int64, state, container string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE service SET state = ?, container = ?, updated_at = ? WHERE id = ?`,
		state, container, now(), id)
	return err
}

// DeleteService удаляет сервис.
func (s *Store) DeleteService(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM service WHERE id = ?`, id)
	return err
}

// PortInUse проверяет, занят ли порт на узле другим сервисом.
func (s *Store) PortInUse(ctx context.Context, nodeID int64, port int, proto string, exceptID int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM service
		WHERE node_id = ? AND port = ? AND proto = ? AND id <> ?`, nodeID, port, proto, exceptID).Scan(&n)
	return n > 0, err
}

func isUnique(err error) bool {
	return err != nil && (containsAny(err.Error(), "UNIQUE constraint failed"))
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if len(sub) > 0 && len(s) >= len(sub) {
			for i := 0; i+len(sub) <= len(s); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
		}
	}
	return false
}
