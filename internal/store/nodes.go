package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Роли узла (ТЗ §5).
const (
	RoleEntry = "entry"
	RoleExit  = "exit"
	RoleRelay = "relay"
)

// Состояния узла.
const (
	NodePending    = "pending"
	NodeInstalling = "installing"
	NodeOnline     = "online"
	NodeOffline    = "offline"
	NodeError      = "error"
)

// Node — узел инфраструктуры.
type Node struct {
	ID      int64
	Name    string
	Address string
	// PublicAddress — адрес, который попадает в конфиг клиентов (внешний IP или
	// имя). Пусто — берётся Address, а для узла с панелью — публичный адрес панели.
	PublicAddress      string
	SSHPort            int
	SSHUser            string
	SSHAuth            string // password | key
	SSHSecret          []byte // зашифровано мастер-ключом, может быть nil
	SSHHostFingerprint string
	Roles              []string
	Status             string
	StatusMessage      string
	AgentVersion       string
	ProtocolVersion    int
	OSName             string
	Arch               string
	Kernel             string
	DockerVersion      string
	Resources          json.RawMessage
	CertSerial         string
	CertNotAfter       int64
	LastSeenAt         int64
	CreatedAt          int64
	UpdatedAt          int64
}

// NodeInput — данные для создания узла.
type NodeInput struct {
	Name    string
	Address string
	// PublicAddress — адрес для конфига клиентов (внешний IP или имя).
	PublicAddress      string
	SSHPort            int
	SSHUser            string
	SSHAuth            string
	SSHSecret          []byte
	SSHHostFingerprint string
	Roles              []string
}

// ValidRoles проверяет набор ролей.
func ValidRoles(roles []string) bool {
	if len(roles) == 0 {
		return false
	}
	for _, r := range roles {
		switch r {
		case RoleEntry, RoleExit, RoleRelay:
		default:
			return false
		}
	}
	return true
}

// CreateNode создаёт узел в состоянии pending.
func (s *Store) CreateNode(ctx context.Context, in NodeInput) (*Node, error) {
	roles, err := json.Marshal(in.Roles)
	if err != nil {
		return nil, err
	}
	ts := now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO node
		(name, address, public_address, ssh_port, ssh_user, ssh_auth, ssh_secret, ssh_host_fingerprint,
		 roles, status, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.Address, strings.TrimSpace(in.PublicAddress), in.SSHPort, in.SSHUser, in.SSHAuth,
		in.SSHSecret, in.SSHHostFingerprint, string(roles), NodePending, ts, ts)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.Node(ctx, id)
}

// Node возвращает узел по идентификатору.
func (s *Store) Node(ctx context.Context, id int64) (*Node, error) {
	row := s.db.QueryRowContext(ctx, nodeColumns+` WHERE id = ?`, id)
	return scanNode(row)
}

// NodeByAddress ищет узел по адресу.
func (s *Store) NodeByAddress(ctx context.Context, addr string) (*Node, error) {
	row := s.db.QueryRowContext(ctx, nodeColumns+` WHERE address = ?`, addr)
	return scanNode(row)
}

// Nodes возвращает все узлы.
func (s *Store) Nodes(ctx context.Context) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, nodeColumns+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, rows.Err()
}

const nodeColumns = `SELECT id, name, address, ssh_port, ssh_user, ssh_auth,
	COALESCE(ssh_secret, X''), ssh_host_fingerprint, roles, status, status_message, agent_version,
	protocol_version, os_name, arch, kernel, docker_version, COALESCE(resources, '{}'), cert_serial, cert_not_after,
	last_seen_at, created_at, updated_at, COALESCE(public_address, '') FROM node`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanNode(row rowScanner) (*Node, error) {
	var n Node
	var roles string
	var resources []byte
	err := row.Scan(&n.ID, &n.Name, &n.Address, &n.SSHPort, &n.SSHUser, &n.SSHAuth, &n.SSHSecret,
		&n.SSHHostFingerprint, &roles, &n.Status, &n.StatusMessage, &n.AgentVersion, &n.ProtocolVersion,
		&n.OSName, &n.Arch, &n.Kernel, &n.DockerVersion, &resources, &n.CertSerial, &n.CertNotAfter,
		&n.LastSeenAt, &n.CreatedAt, &n.UpdatedAt, &n.PublicAddress)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	n.Resources = json.RawMessage(resources)
	if err := json.Unmarshal([]byte(roles), &n.Roles); err != nil {
		n.Roles = []string{}
	}
	return &n, nil
}

// ErrDuplicate возвращается при нарушении уникальности.
var ErrDuplicate = errors.New("запись уже существует")

// UpdateNodeStatus меняет состояние и сообщение.
func (s *Store) UpdateNodeStatus(ctx context.Context, id int64, status, message string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node SET status = ?, status_message = ?, updated_at = ? WHERE id = ?`,
		status, message, now(), id)
	return err
}

// SetNodeRoles сохраняет роли узла.
func (s *Store) SetNodeRoles(ctx context.Context, id int64, roles []string) error {
	b, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE node SET roles = ?, updated_at = ? WHERE id = ?`, string(b), now(), id)
	return err
}

// NodeHello — сведения, которые агент сообщает при подключении.
type NodeHello struct {
	AgentVersion    string
	ProtocolVersion int
	OSName          string
	Arch            string
	Kernel          string
	DockerVersion   string
	Resources       json.RawMessage
}

// UpdateNodeHello сохраняет данные агента и отмечает узел онлайн.
func (s *Store) UpdateNodeHello(ctx context.Context, id int64, h NodeHello) error {
	res := h.Resources
	if len(res) == 0 {
		res = json.RawMessage(`{}`)
	}
	ts := now()
	_, err := s.db.ExecContext(ctx, `UPDATE node SET status = ?, status_message = '', agent_version = ?,
		protocol_version = ?, os_name = ?, arch = ?, kernel = ?, docker_version = ?, resources = ?,
		last_seen_at = ?, updated_at = ? WHERE id = ?`,
		NodeOnline, h.AgentVersion, h.ProtocolVersion, h.OSName, h.Arch, h.Kernel,
		h.DockerVersion, string(res), ts, ts, id)
	return err
}

// TouchNode обновляет время последней связи.
func (s *Store) TouchNode(ctx context.Context, id int64) error {
	ts := now()
	_, err := s.db.ExecContext(ctx, `UPDATE node SET last_seen_at = ?, updated_at = ? WHERE id = ?`, ts, ts, id)
	return err
}

// SetNodePublicAddress сохраняет адрес, который попадает в конфиг клиентов.
func (s *Store) SetNodePublicAddress(ctx context.Context, id int64, address string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node SET public_address = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(address), now(), id)
	return err
}

// UpdateNodeSSH меняет адрес, порт и пользователя SSH.
func (s *Store) UpdateNodeSSH(ctx context.Context, id int64, address string, port int, user string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node SET address = ?, ssh_port = ?, ssh_user = ?, updated_at = ? WHERE id = ?`,
		address, port, user, now(), id)
	return err
}

// SetNodeCert сохраняет серийный номер сертификата узла.
func (s *Store) SetNodeCert(ctx context.Context, id int64, serial string, notAfter int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node SET cert_serial = ?, cert_not_after = ?, updated_at = ? WHERE id = ?`,
		serial, notAfter, now(), id)
	return err
}

// SetNodeSSHSecret сохраняет (или стирает) зашифрованные SSH-данные.
func (s *Store) SetNodeSSHSecret(ctx context.Context, id int64, secret []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node SET ssh_secret = ?, updated_at = ? WHERE id = ?`, secret, now(), id)
	return err
}

// DeleteNode удаляет узел вместе с токенами, метриками и установками.
func (s *Store) DeleteNode(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM node WHERE id = ?`, id)
	return err
}

// NodeCertBySerial ищет узел по серийному номеру сертификата.
func (s *Store) NodeCertBySerial(ctx context.Context, serial string) (*Node, error) {
	row := s.db.QueryRowContext(ctx, nodeColumns+` WHERE cert_serial = ?`, serial)
	return scanNode(row)
}

// NodeToken — одноразовый токен регистрации агента.
type NodeToken struct {
	Hash      string
	NodeID    int64
	CreatedAt int64
	ExpiresAt int64
	UsedAt    sql.NullInt64
}

// CreateNodeToken сохраняет хэш токена.
func (s *Store) CreateNodeToken(ctx context.Context, nodeID int64, hash string, ttl time.Duration) error {
	ts := now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_token(token_hash, node_id, created_at, expires_at)
		VALUES(?, ?, ?, ?)`, hash, nodeID, ts, ts+int64(ttl.Seconds()))
	return err
}

// ConsumeNodeToken проверяет и помечает токен использованным.
// Возвращает идентификатор узла.
func (s *Store) ConsumeNodeToken(ctx context.Context, hash string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID int64
	var expires int64
	var used sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT node_id, expires_at, used_at FROM node_token WHERE token_hash = ?`, hash).
		Scan(&nodeID, &expires, &used)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if used.Valid {
		return 0, ErrTokenUsed
	}
	if expires < now() {
		return 0, ErrTokenExpired
	}
	if _, err := tx.ExecContext(ctx, `UPDATE node_token SET used_at = ? WHERE token_hash = ?`, now(), hash); err != nil {
		return 0, err
	}
	return nodeID, tx.Commit()
}

// ErrTokenUsed и ErrTokenExpired — причины отказа токена.
var (
	ErrTokenUsed    = errors.New("токен уже использован")
	ErrTokenExpired = errors.New("срок действия токена истёк")
)

// AddNodeMetric сохраняет точку метрик.
func (s *Store) AddNodeMetric(ctx context.Context, nodeID int64, m NodeMetric) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO node_metric
		(node_id, at, cpu_percent, mem_used, mem_total, disk_used, disk_total, load1, uptime)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		nodeID, now(), m.CPUPercent, m.MemUsed, m.MemTotal, m.DiskUsed, m.DiskTotal, m.Load1, m.Uptime)
	return err
}

// NodeMetric — одна точка метрик узла.
type NodeMetric struct {
	CPUPercent float64
	MemUsed    int64
	MemTotal   int64
	DiskUsed   int64
	DiskTotal  int64
	Load1      float64
	Uptime     int64
}

// LatestNodeMetric возвращает последнюю точку метрик узла.
func (s *Store) LatestNodeMetric(ctx context.Context, nodeID int64) (*NodeMetric, error) {
	var m NodeMetric
	err := s.db.QueryRowContext(ctx, `SELECT cpu_percent, mem_used, mem_total, disk_used,
		disk_total, load1, uptime FROM node_metric WHERE node_id = ? ORDER BY at DESC, id DESC LIMIT 1`,
		nodeID).Scan(&m.CPUPercent, &m.MemUsed, &m.MemTotal, &m.DiskUsed, &m.DiskTotal, &m.Load1, &m.Uptime)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &m, nil
}

// PurgeNodeMetrics удаляет метрики старше указанного времени.
func (s *Store) PurgeNodeMetrics(ctx context.Context, olderThan int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM node_metric WHERE at < ?`, olderThan)
	return err
}

// RevokeCert добавляет серийный номер в список отозванных.
func (s *Store) RevokeCert(ctx context.Context, serial, reason string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO revoked_cert(serial, revoked_at, reason) VALUES(?, ?, ?)
		ON CONFLICT(serial) DO NOTHING`, serial, now(), reason)
	return err
}

// IsCertRevoked проверяет серийный номер.
func (s *Store) IsCertRevoked(ctx context.Context, serial string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM revoked_cert WHERE serial = ?`, serial).Scan(&n)
	return n > 0, err
}

// StartInstall создаёт запись об установке.
func (s *Store) StartInstall(ctx context.Context, nodeID int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO node_install(node_id, started_at, status) VALUES(?, ?, 'running')`,
		nodeID, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishInstall закрывает запись об установке.
func (s *Store) FinishInstall(ctx context.Context, id int64, status, log string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE node_install SET finished_at = ?, status = ?, log = ? WHERE id = ?`,
		now(), status, log, id)
	return err
}

// LastInstallLog возвращает журнал последней установки узла.
func (s *Store) LastInstallLog(ctx context.Context, nodeID int64) (status, log string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT status, log FROM node_install WHERE node_id = ? ORDER BY id DESC LIMIT 1`, nodeID).
		Scan(&status, &log)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return status, log, err
}
