package store

import (
	"context"
	"database/sql"
	"errors"
)

// Действия правил.
const (
	ActionDirect = "direct"
	ActionProxy  = "proxy"
)

// Виды правил и списков.
const (
	KindDomain = "domain"
	KindCIDR   = "cidr"
)

// Rule — ручное правило маршрутизации (ТЗ §8.1).
type Rule struct {
	ID        int64
	ChainID   sql.NullInt64
	Action    string
	Kind      string
	Value     string
	Note      string
	CreatedAt int64
}

// ListSource — источник списка маршрутизации.
type ListSource struct {
	Key       string
	Name      string
	URL       string
	Kind      string
	Target    string
	Enabled   bool
	License   string
	UpdatedAt int64
	Entries   int
	SHA256    string
	Error     string
}

// BuiltinLists — источники по умолчанию (docs/research.md §5).
var BuiltinLists = []ListSource{
	{
		Key: "ru-cidr", Name: "Российские подсети (RIR)",
		URL:  "https://raw.githubusercontent.com/ipverse/rir-ip/master/country/ru/ipv4-aggregated.txt",
		Kind: KindCIDR, Target: ActionDirect, Enabled: true, License: "MIT",
	},
	{
		Key: "games-direct", Name: "Игровые сервисы напрямую (Steam, Epic, консоли)",
		URL:  "https://raw.githubusercontent.com/un1t-h/unit-panel/main/lists/games-direct.txt",
		Kind: KindDomain, Target: ActionDirect, Enabled: true, License: "MIT",
	},
	{
		Key: "blocked-domains", Name: "Заблокированные домены (Re:filter)",
		URL:  "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/domains_all.lst",
		Kind: KindDomain, Target: ActionProxy, Enabled: true, License: "MIT",
	},
	{
		Key: "blocked-ips", Name: "Заблокированные подсети (Re:filter)",
		URL:  "https://raw.githubusercontent.com/1andrevich/Re-filter-lists/main/ipsum.lst",
		Kind: KindCIDR, Target: ActionProxy, Enabled: true, License: "MIT",
	},
}

// SetListEnabled включает или выключает источник списка.
func (s *Store) SetListEnabled(ctx context.Context, key string, enabled bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE list_source SET enabled = ? WHERE key = ?`, boolInt(enabled), key)
	return err
}

// EnsureListSources создаёт недостающие источники.
func (s *Store) EnsureListSources(ctx context.Context) error {
	for _, src := range BuiltinLists {
		_, err := s.db.ExecContext(ctx, `INSERT INTO list_source
			(key, name, url, kind, target, enabled, license, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, 0)
			ON CONFLICT(key) DO NOTHING`,
			src.Key, src.Name, src.URL, src.Kind, src.Target, boolInt(src.Enabled), src.License)
		if err != nil {
			return err
		}
	}
	return nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// ListSources перечисляет источники.
func (s *Store) ListSources(ctx context.Context) ([]ListSource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, name, url, kind, target, enabled, license,
		updated_at, entries, sha256, error FROM list_source ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListSource
	for rows.Next() {
		var l ListSource
		var enabled int
		if err := rows.Scan(&l.Key, &l.Name, &l.URL, &l.Kind, &l.Target, &enabled, &l.License,
			&l.UpdatedAt, &l.Entries, &l.SHA256, &l.Error); err != nil {
			return nil, err
		}
		l.Enabled = enabled == 1
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListSource возвращает источник по ключу.
func (s *Store) ListSource(ctx context.Context, key string) (*ListSource, error) {
	var l ListSource
	var enabled int
	err := s.db.QueryRowContext(ctx, `SELECT key, name, url, kind, target, enabled, license,
		updated_at, entries, sha256, error FROM list_source WHERE key = ?`, key).
		Scan(&l.Key, &l.Name, &l.URL, &l.Kind, &l.Target, &enabled, &l.License,
			&l.UpdatedAt, &l.Entries, &l.SHA256, &l.Error)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	l.Enabled = enabled == 1
	return &l, nil
}

// SaveListContent сохраняет успешно загруженный список.
func (s *Store) SaveListContent(ctx context.Context, key string, content []byte, sha string, entries int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE list_source SET content = ?, sha256 = ?, entries = ?,
		updated_at = ?, error = '' WHERE key = ?`, content, sha, entries, now(), key)
	return err
}

// FailListFetch фиксирует неудачную загрузку, оставляя прежнее содержимое (ТЗ §8.2).
func (s *Store) FailListFetch(ctx context.Context, key, message string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE list_source SET error = ? WHERE key = ?`, message, key)
	return err
}

// ListContent возвращает сохранённое содержимое списка.
func (s *Store) ListContent(ctx context.Context, key string) ([]byte, string, error) {
	var content []byte
	var sha string
	err := s.db.QueryRowContext(ctx, `SELECT content, sha256 FROM list_source WHERE key = ?`, key).
		Scan(&content, &sha)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	return content, sha, nil
}

// ListSourceMeta — компактные сведения для ревизии.
type ListSourceMeta struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// EnabledListMeta перечисляет включённые источники с хешем содержимого.
func (s *Store) EnabledListMeta(ctx context.Context) ([]ListSourceMeta, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, sha256, kind, target FROM list_source
		WHERE enabled = 1 AND content IS NOT NULL AND length(content) > 0 ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ListSourceMeta
	for rows.Next() {
		var m ListSourceMeta
		if err := rows.Scan(&m.Key, &m.SHA256, &m.Kind, &m.Target); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateRule добавляет правило.
func (s *Store) CreateRule(ctx context.Context, r Rule) (*Rule, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO rule(chain_id, action, kind, value, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?)`, r.ChainID, r.Action, r.Kind, r.Value, r.Note, now())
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
	return s.Rule(ctx, id)
}

// Rule возвращает правило.
func (s *Store) Rule(ctx context.Context, id int64) (*Rule, error) {
	var r Rule
	err := s.db.QueryRowContext(ctx, `SELECT id, chain_id, action, kind, value, note, created_at
		FROM rule WHERE id = ?`, id).
		Scan(&r.ID, &r.ChainID, &r.Action, &r.Kind, &r.Value, &r.Note, &r.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

// Rules перечисляет правила (все или для цепочки).
func (s *Store) Rules(ctx context.Context, chainID int64) ([]Rule, error) {
	query := `SELECT id, chain_id, action, kind, value, note, created_at FROM rule ORDER BY id`
	args := []any{}
	if chainID > 0 {
		query = `SELECT id, chain_id, action, kind, value, note, created_at FROM rule
			WHERE chain_id IS NULL OR chain_id = ? ORDER BY id`
		args = append(args, chainID)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.ChainID, &r.Action, &r.Kind, &r.Value, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRule удаляет правило.
func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM rule WHERE id = ?`, id)
	return err
}
