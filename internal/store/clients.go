package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Client — человек или устройство.
type Client struct {
	ID                int64
	Name              string
	Notes             string
	Enabled           bool
	TrafficLimitBytes sql.NullInt64
	ExpiresAt         sql.NullInt64
	CreatedAt         int64
	UpdatedAt         int64
}

// Profile — профиль клиента на конкретном узле.
type Profile struct {
	ID           int64
	ClientID     int64
	NodeID       int64
	Protocol     string
	Label        string // человекочитаемое имя профиля (телефон, ноутбук)
	Address      string
	PublicKey    string
	PresharedKey []byte // зашифровано
	PrivateKey   []byte // зашифровано
	Obfuscation  string
	CreatedAt    int64
	RevokedAt    sql.NullInt64
}

// Revision — применённая (или пытающаяся примениться) конфигурация узла.
type Revision struct {
	ID        int64
	NodeID    int64
	Number    int64
	SHA256    string
	Document  json.RawMessage
	Status    string
	Error     string
	CreatedAt int64
	AppliedAt sql.NullInt64
}

// ShareLink — временная ссылка на конфигурацию.
type ShareLink struct {
	TokenHash string
	ProfileID int64
	CreatedAt int64
	ExpiresAt int64
	MaxUses   int
	Uses      int
}

// ClientStat — срез трафика профиля.
type ClientStat struct {
	ProfileID   int64
	At          int64
	RxBytes     int64
	TxBytes     int64
	HandshakeAt int64
}

// CreateClient создаёт клиента.
func (s *Store) CreateClient(ctx context.Context, name, notes string) (*Client, error) {
	ts := now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO client(name, notes, enabled, created_at, updated_at)
		VALUES(?, ?, 1, ?, ?)`, name, notes, ts, ts)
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
	return s.Client(ctx, id)
}

const clientColumns = `SELECT id, name, notes, enabled, traffic_limit_bytes, expires_at,
	created_at, updated_at FROM client`

func scanClient(row rowScanner) (*Client, error) {
	var c Client
	var enabled int
	err := row.Scan(&c.ID, &c.Name, &c.Notes, &enabled, &c.TrafficLimitBytes, &c.ExpiresAt,
		&c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	c.Enabled = enabled == 1
	return &c, nil
}

// Client возвращает клиента.
func (s *Store) Client(ctx context.Context, id int64) (*Client, error) {
	return scanClient(s.db.QueryRowContext(ctx, clientColumns+` WHERE id = ?`, id))
}

// Clients перечисляет клиентов.
func (s *Store) Clients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, clientColumns+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// SetClientEnabled включает или отключает клиента.
func (s *Store) SetClientEnabled(ctx context.Context, id int64, enabled bool) error {
	v := 0
	if enabled {
		v = 1
	}
	_, err := s.db.ExecContext(ctx, `UPDATE client SET enabled = ?, updated_at = ? WHERE id = ?`, v, now(), id)
	return err
}

// DeleteClient удаляет клиента вместе с профилями.
func (s *Store) DeleteClient(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM client WHERE id = ?`, id)
	return err
}

// CreateProfile добавляет профиль.
func (s *Store) CreateProfile(ctx context.Context, p Profile) (*Profile, error) {
	if p.Protocol == "" {
		p.Protocol = "awg"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO profile
		(client_id, node_id, protocol, label, address, public_key, preshared_key, private_key, obfuscation, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ClientID, p.NodeID, p.Protocol, p.Label, p.Address, p.PublicKey, p.PresharedKey, p.PrivateKey, p.Obfuscation, now())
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
	return s.Profile(ctx, id)
}

const profileColumns = `SELECT id, client_id, node_id, protocol, label, address, public_key,
	COALESCE(preshared_key, X''), private_key, obfuscation, created_at, revoked_at FROM profile`

func scanProfile(row rowScanner) (*Profile, error) {
	var p Profile
	err := row.Scan(&p.ID, &p.ClientID, &p.NodeID, &p.Protocol, &p.Label, &p.Address, &p.PublicKey,
		&p.PresharedKey, &p.PrivateKey, &p.Obfuscation, &p.CreatedAt, &p.RevokedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

// Profile возвращает профиль.
func (s *Store) Profile(ctx context.Context, id int64) (*Profile, error) {
	return scanProfile(s.db.QueryRowContext(ctx, profileColumns+` WHERE id = ?`, id))
}

// ProfilesByClient перечисляет профили клиента.
func (s *Store) ProfilesByClient(ctx context.Context, clientID int64) ([]Profile, error) {
	return s.queryProfiles(ctx, ` WHERE client_id = ? ORDER BY id`, clientID)
}

// ActiveProfilesByNode перечисляет активные профили узла.
func (s *Store) ActiveProfilesByNode(ctx context.Context, nodeID int64) ([]Profile, error) {
	return s.queryProfiles(ctx, ` WHERE node_id = ? AND revoked_at IS NULL ORDER BY id`, nodeID)
}

// ActiveProfilesByNodeEnabled — только профили включённых клиентов.
func (s *Store) ActiveProfilesByNodeEnabled(ctx context.Context, nodeID int64) ([]Profile, error) {
	return s.queryProfiles(ctx, ` WHERE p.node_id = ? AND p.revoked_at IS NULL AND c.enabled = 1
		ORDER BY p.id`, nodeID, true)
}

func (s *Store) queryProfiles(ctx context.Context, tail string, args ...any) ([]Profile, error) {
	query := profileColumns + tail
	if strings.Contains(tail, "c.enabled") {
		// Запрос с соединением: выбираем только активные профили включённых клиентов.
		query = `SELECT p.id, p.client_id, p.node_id, p.protocol, p.label, p.address, p.public_key,
			COALESCE(p.preshared_key, X''), p.private_key, p.obfuscation, p.created_at, p.revoked_at
			FROM profile p JOIN client c ON c.id = p.client_id` + tail
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Profile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// RevokeProfile помечает профиль отозванным.
func (s *Store) RevokeProfile(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE profile SET revoked_at = ? WHERE id = ?`, now(), id)
	return err
}

// DeleteProfile удаляет профиль и связанные закрепления/статистику.
func (s *Store) DeleteProfile(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM profile WHERE id = ?`, id)
	return err
}

// SetProfileLabel задаёт человекочитаемое имя профиля.
func (s *Store) SetProfileLabel(ctx context.Context, id int64, label string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE profile SET label = ? WHERE id = ?`, label, id)
	return err
}

// NextProfileAddress выдаёт следующий свободный адрес в подсети.
func (s *Store) NextProfileAddress(ctx context.Context, nodeID int64, subnet string) (string, error) {
	prefix, err := subnetPrefix(subnet)
	if err != nil {
		return "", err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT address FROM profile WHERE node_id = ?`, nodeID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	used := map[int]bool{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return "", err
		}
		if ip, err := parseLastOctet(addr); err == nil {
			used[ip] = true
		}
	}
	for i := 2; i < 255; i++ {
		if !used[i] {
			return fmt.Sprintf("%s.%d", prefix, i), nil
		}
	}
	return "", errors.New("в подсети закончились адреса")
}

func subnetPrefix(subnet string) (string, error) {
	parts := strings.Split(strings.Split(subnet, "/")[0], ".")
	if len(parts) != 4 {
		return "", fmt.Errorf("некорректная подсеть %q", subnet)
	}
	return strings.Join(parts[:3], "."), nil
}

func parseLastOctet(addr string) (int, error) {
	parts := strings.Split(strings.Split(addr, "/")[0], ".")
	if len(parts) != 4 {
		return 0, errors.New("некорректный адрес")
	}
	return strconv.Atoi(parts[3])
}

// NextRevisionNumber возвращает следующий номер ревизии для узла.
func (s *Store) NextRevisionNumber(ctx context.Context, nodeID int64) (int64, error) {
	var max sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(number) FROM revision WHERE node_id = ?`, nodeID).
		Scan(&max); err != nil {
		return 0, err
	}
	if !max.Valid {
		return 1, nil
	}
	return max.Int64 + 1, nil
}

// CreateRevision сохраняет документ ревизии.
func (s *Store) CreateRevision(ctx context.Context, nodeID, number int64, sum string, doc []byte) (*Revision, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO revision(node_id, number, sha256, document, status, created_at)
		VALUES(?, ?, ?, ?, 'pending', ?)`, nodeID, number, sum, string(doc), now())
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.Revision(ctx, id)
}

// Revision возвращает ревизию.
func (s *Store) Revision(ctx context.Context, id int64) (*Revision, error) {
	var r Revision
	var doc []byte
	err := s.db.QueryRowContext(ctx, `SELECT id, node_id, number, sha256, document, status, error,
		created_at, applied_at FROM revision WHERE id = ?`, id).
		Scan(&r.ID, &r.NodeID, &r.Number, &r.SHA256, &doc, &r.Status, &r.Error, &r.CreatedAt, &r.AppliedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Document = json.RawMessage(doc)
	return &r, nil
}

// FinishRevision фиксирует результат применения.
func (s *Store) FinishRevision(ctx context.Context, id int64, status, errMsg string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE revision SET status = ?, error = ?, applied_at = ? WHERE id = ?`,
		status, errMsg, now(), id)
	return err
}

// LastRevision возвращает последнюю ревизию узла.
func (s *Store) LastRevision(ctx context.Context, nodeID int64) (*Revision, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM revision WHERE node_id = ? ORDER BY number DESC LIMIT 1`, nodeID).
		Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return s.Revision(ctx, id)
}

// CreateShareLink сохраняет хэш токена ссылки.
func (s *Store) CreateShareLink(ctx context.Context, l ShareLink) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO share_link(token_hash, profile_id, created_at, expires_at, max_uses, uses)
		VALUES(?, ?, ?, ?, ?, 0)`, l.TokenHash, l.ProfileID, l.CreatedAt, l.ExpiresAt, l.MaxUses)
	return err
}

// UseShareLink проверяет ссылку и увеличивает счётчик использований.
func (s *Store) UseShareLink(ctx context.Context, tokenHash string) (*ShareLink, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var l ShareLink
	err = tx.QueryRowContext(ctx, `SELECT token_hash, profile_id, created_at, expires_at, max_uses, uses
		FROM share_link WHERE token_hash = ?`, tokenHash).
		Scan(&l.TokenHash, &l.ProfileID, &l.CreatedAt, &l.ExpiresAt, &l.MaxUses, &l.Uses)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if l.ExpiresAt < now() {
		return nil, ErrTokenExpired
	}
	if l.MaxUses > 0 && l.Uses >= l.MaxUses {
		return nil, ErrTokenUsed
	}
	if _, err := tx.ExecContext(ctx, `UPDATE share_link SET uses = uses + 1 WHERE token_hash = ?`, tokenHash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	l.Uses++
	return &l, nil
}

// AddClientStat сохраняет срез трафика.
func (s *Store) AddClientStat(ctx context.Context, st ClientStat) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO client_stat(profile_id, at, rx_bytes, tx_bytes, handshake_at)
		VALUES(?, ?, ?, ?, ?)`, st.ProfileID, now(), st.RxBytes, st.TxBytes, st.HandshakeAt)
	return err
}

// LatestClientStats возвращает последний срез по профилям узла.
func (s *Store) LatestClientStats(ctx context.Context, nodeID int64) (map[int64]ClientStat, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT cs.profile_id, cs.at, cs.rx_bytes, cs.tx_bytes, cs.handshake_at
		FROM client_stat cs
		JOIN profile p ON p.id = cs.profile_id
		WHERE p.node_id = ? AND cs.id IN (
			SELECT MAX(id) FROM client_stat GROUP BY profile_id
		)`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]ClientStat{}
	for rows.Next() {
		var st ClientStat
		if err := rows.Scan(&st.ProfileID, &st.At, &st.RxBytes, &st.TxBytes, &st.HandshakeAt); err != nil {
			return nil, err
		}
		out[st.ProfileID] = st
	}
	return out, rows.Err()
}
