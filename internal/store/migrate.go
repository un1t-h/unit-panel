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
	{
		version: 2,
		name:    "nodes, tokens, installs, metrics",
		stmts: []string{
			`CREATE TABLE node (
				id                   INTEGER PRIMARY KEY AUTOINCREMENT,
				name                 TEXT    NOT NULL UNIQUE,
				address              TEXT    NOT NULL,
				ssh_port             INTEGER NOT NULL DEFAULT 22,
				ssh_user             TEXT    NOT NULL DEFAULT 'root',
				ssh_auth             TEXT    NOT NULL DEFAULT 'key',
				ssh_secret           BLOB,
				ssh_host_fingerprint TEXT    NOT NULL,
				roles                TEXT    NOT NULL DEFAULT '[]',
				status               TEXT    NOT NULL DEFAULT 'pending',
				status_message       TEXT    NOT NULL DEFAULT '',
				agent_version        TEXT    NOT NULL DEFAULT '',
				protocol_version     INTEGER NOT NULL DEFAULT 0,
				os_name              TEXT    NOT NULL DEFAULT '',
				arch                 TEXT    NOT NULL DEFAULT '',
				kernel               TEXT    NOT NULL DEFAULT '',
				docker_version       TEXT    NOT NULL DEFAULT '',
				resources            TEXT    NOT NULL DEFAULT '{}',
				cert_serial          TEXT    NOT NULL DEFAULT '',
				cert_not_after       INTEGER NOT NULL DEFAULT 0,
				last_seen_at         INTEGER NOT NULL DEFAULT 0,
				created_at           INTEGER NOT NULL,
				updated_at           INTEGER NOT NULL
			)`,
			`CREATE TABLE node_token (
				token_hash TEXT    PRIMARY KEY,
				node_id    INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL,
				used_at    INTEGER
			)`,
			`CREATE TABLE node_install (
				id          INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id     INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				started_at  INTEGER NOT NULL,
				finished_at INTEGER,
				status      TEXT    NOT NULL DEFAULT 'running',
				log         TEXT    NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX node_install_node ON node_install(node_id, id DESC)`,
			`CREATE TABLE node_metric (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id    INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				at         INTEGER NOT NULL,
				cpu_percent REAL   NOT NULL DEFAULT 0,
				mem_used   INTEGER NOT NULL DEFAULT 0,
				mem_total  INTEGER NOT NULL DEFAULT 0,
				disk_used  INTEGER NOT NULL DEFAULT 0,
				disk_total INTEGER NOT NULL DEFAULT 0,
				load1      REAL    NOT NULL DEFAULT 0,
				uptime     INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX node_metric_node_at ON node_metric(node_id, at)`,
			`CREATE TABLE revoked_cert (
				serial     TEXT PRIMARY KEY,
				revoked_at INTEGER NOT NULL,
				reason     TEXT    NOT NULL DEFAULT ''
			)`,
		},
	},
	{
		version: 3,
		name:    "services, clients, profiles, shares, revisions, stats",
		stmts: []string{
			`CREATE TABLE service (
				id          INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id     INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				type        TEXT    NOT NULL,
				name        TEXT    NOT NULL,
				port        INTEGER NOT NULL,
				proto       TEXT    NOT NULL DEFAULT 'udp',
				subnet      TEXT    NOT NULL DEFAULT '',
				mtu         INTEGER NOT NULL DEFAULT 1280,
				obfuscation TEXT    NOT NULL DEFAULT 'compat',
				secret      BLOB,
				config      TEXT    NOT NULL DEFAULT '{}',
				state       TEXT    NOT NULL DEFAULT 'desired',
				container   TEXT    NOT NULL DEFAULT '',
				updated_at  INTEGER NOT NULL,
				created_at  INTEGER NOT NULL,
				UNIQUE(node_id, name)
			)`,
			`CREATE TABLE client (
				id                  INTEGER PRIMARY KEY AUTOINCREMENT,
				name                TEXT    NOT NULL UNIQUE,
				notes               TEXT    NOT NULL DEFAULT '',
				enabled             INTEGER NOT NULL DEFAULT 1,
				traffic_limit_bytes INTEGER,
				expires_at          INTEGER,
				created_at          INTEGER NOT NULL,
				updated_at          INTEGER NOT NULL
			)`,
			`CREATE TABLE profile (
				id            INTEGER PRIMARY KEY AUTOINCREMENT,
				client_id     INTEGER NOT NULL REFERENCES client(id) ON DELETE CASCADE,
				node_id       INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				protocol      TEXT    NOT NULL DEFAULT 'awg',
				address       TEXT    NOT NULL,
				public_key    TEXT    NOT NULL,
				preshared_key BLOB,
				private_key   BLOB    NOT NULL,
				obfuscation   TEXT    NOT NULL DEFAULT 'compat',
				created_at    INTEGER NOT NULL,
				revoked_at    INTEGER,
				UNIQUE(node_id, address),
				UNIQUE(node_id, public_key)
			)`,
			`CREATE INDEX profile_client ON profile(client_id)`,
			`CREATE TABLE share_link (
				token_hash TEXT    PRIMARY KEY,
				profile_id INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL,
				max_uses   INTEGER NOT NULL DEFAULT 1,
				uses       INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE TABLE revision (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				node_id    INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				number     INTEGER NOT NULL,
				sha256     TEXT    NOT NULL,
				document   TEXT    NOT NULL,
				status     TEXT    NOT NULL DEFAULT 'pending',
				error      TEXT    NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL,
				applied_at INTEGER
			)`,
			`CREATE INDEX revision_node ON revision(node_id, number DESC)`,
			`CREATE TABLE client_stat (
				id           INTEGER PRIMARY KEY AUTOINCREMENT,
				profile_id   INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
				at           INTEGER NOT NULL,
				rx_bytes     INTEGER NOT NULL DEFAULT 0,
				tx_bytes     INTEGER NOT NULL DEFAULT 0,
				handshake_at INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX client_stat_profile ON client_stat(profile_id, at)`,
		},
	},
	{
		version: 4,
		name:    "links and chains",
		stmts: []string{
			`CREATE TABLE link (
				id            INTEGER PRIMARY KEY AUTOINCREMENT,
				name          TEXT    NOT NULL,
				entry_node_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				exit_node_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				port          INTEGER NOT NULL,
				username      TEXT    NOT NULL,
				password      BLOB,
				state         TEXT    NOT NULL DEFAULT 'pending',
				created_at    INTEGER NOT NULL,
				updated_at    INTEGER NOT NULL,
				UNIQUE(entry_node_id, exit_node_id, port)
			)`,
			`CREATE TABLE chain (
				id            INTEGER PRIMARY KEY AUTOINCREMENT,
				name          TEXT    NOT NULL,
				entry_node_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				exit_node_id  INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
				mode          TEXT    NOT NULL DEFAULT 'blocked-only',
				on_failure    TEXT    NOT NULL DEFAULT 'fail-closed',
				created_at    INTEGER NOT NULL,
				updated_at    INTEGER NOT NULL
			)`,
			`CREATE TABLE chain_link (
				chain_id INTEGER NOT NULL REFERENCES chain(id) ON DELETE CASCADE,
				link_id  INTEGER NOT NULL REFERENCES link(id) ON DELETE CASCADE,
				position INTEGER NOT NULL,
				PRIMARY KEY(chain_id, link_id)
			)`,
		},
	},
	{
		version: 5,
		name:    "routing rules and list sources",
		stmts: []string{
			`CREATE TABLE rule (
				id         INTEGER PRIMARY KEY AUTOINCREMENT,
				chain_id   INTEGER REFERENCES chain(id) ON DELETE CASCADE,
				action     TEXT    NOT NULL,
				kind       TEXT    NOT NULL,
				value      TEXT    NOT NULL,
				note       TEXT    NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL,
				UNIQUE(chain_id, action, kind, value)
			)`,
			`CREATE TABLE list_source (
				key        TEXT    PRIMARY KEY,
				name       TEXT    NOT NULL,
				url        TEXT    NOT NULL,
				kind       TEXT    NOT NULL,
				target     TEXT    NOT NULL,
				enabled    INTEGER NOT NULL DEFAULT 1,
				license    TEXT    NOT NULL DEFAULT '',
				updated_at INTEGER NOT NULL DEFAULT 0,
				entries    INTEGER NOT NULL DEFAULT 0,
				sha256     TEXT    NOT NULL DEFAULT '',
				error      TEXT    NOT NULL DEFAULT '',
				content    BLOB
			)`,
		},
	},
	{
		version: 6,
		name:    "traffic history",
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS traffic_point (
				step     TEXT    NOT NULL,
				scope    TEXT    NOT NULL,
				ref_id   INTEGER NOT NULL,
				bucket   INTEGER NOT NULL,
				rx_bytes INTEGER NOT NULL DEFAULT 0,
				tx_bytes INTEGER NOT NULL DEFAULT 0,
				PRIMARY KEY(step, scope, ref_id, bucket)
			)`,
			`CREATE INDEX IF NOT EXISTS traffic_point_lookup ON traffic_point(step, bucket)`,
			`CREATE TABLE IF NOT EXISTS traffic_counter (
				scope      TEXT    NOT NULL,
				ref_id     INTEGER NOT NULL,
				rx_bytes   INTEGER NOT NULL DEFAULT 0,
				tx_bytes   INTEGER NOT NULL DEFAULT 0,
				updated_at INTEGER NOT NULL,
				PRIMARY KEY(scope, ref_id)
			)`,
		},
	},
	{
		version: 7,
		name:    "chain failover",
		stmts: []string{
			`ALTER TABLE chain ADD COLUMN backup_chain_id INTEGER REFERENCES chain(id) ON DELETE SET NULL`,
			`CREATE TABLE IF NOT EXISTS chain_active (
				entry_node_id INTEGER PRIMARY KEY REFERENCES node(id) ON DELETE CASCADE,
				chain_id      INTEGER NOT NULL REFERENCES chain(id) ON DELETE CASCADE,
				since         INTEGER NOT NULL,
				reason        TEXT    NOT NULL DEFAULT ''
			)`,
		},
	},
	{
		version: 8,
		name:    "node public address",
		stmts: []string{
			`ALTER TABLE node ADD COLUMN public_address TEXT NOT NULL DEFAULT ''`,
		},
	},
	{
		version: 9,
		name:    "multi-exit, balancing and health",
		stmts: []string{
			`ALTER TABLE chain ADD COLUMN balance INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE chain_link ADD COLUMN weight INTEGER NOT NULL DEFAULT 1`,
			`ALTER TABLE chain_link ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1`,
			`CREATE TABLE client_exit (
				profile_id  INTEGER PRIMARY KEY REFERENCES profile(id) ON DELETE CASCADE,
				link_id     INTEGER NOT NULL REFERENCES link(id) ON DELETE CASCADE,
				assigned_at INTEGER NOT NULL,
				reason      TEXT    NOT NULL DEFAULT '',
				manual      INTEGER NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX client_exit_link ON client_exit(link_id)`,
			`CREATE TABLE exit_health (
				link_id       INTEGER PRIMARY KEY REFERENCES link(id) ON DELETE CASCADE,
				rtt_ms        INTEGER NOT NULL DEFAULT 0,
				download_kbps INTEGER NOT NULL DEFAULT 0,
				upload_kbps   INTEGER NOT NULL DEFAULT 0,
				cpu_percent   REAL    NOT NULL DEFAULT 0,
				load1         REAL    NOT NULL DEFAULT 0,
				checked_at    INTEGER NOT NULL DEFAULT 0,
				error         TEXT    NOT NULL DEFAULT ''
			)`,
			// Старый одиночный клиент заменяется сервисами tt-client-<linkID>,
			// которые панель генерирует из активной цепочки.
			`DELETE FROM service WHERE type = 'tt-client'`,
		},
	},
	{
		version: 10,
		name:    "profile label",
		stmts: []string{
			`ALTER TABLE profile ADD COLUMN label TEXT NOT NULL DEFAULT ''`,
		},
	},
	{
		version: 11,
		name:    "exit health samples",
		stmts: []string{
			`CREATE TABLE exit_sample (
				id            INTEGER PRIMARY KEY AUTOINCREMENT,
				link_id       INTEGER NOT NULL REFERENCES link(id) ON DELETE CASCADE,
				at            INTEGER NOT NULL,
				rtt_ms        INTEGER NOT NULL DEFAULT 0,
				download_kbps INTEGER NOT NULL DEFAULT 0,
				cpu_percent   REAL    NOT NULL DEFAULT 0,
				load1         REAL    NOT NULL DEFAULT 0
			)`,
			`CREATE INDEX exit_sample_link_at ON exit_sample(link_id, at)`,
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
