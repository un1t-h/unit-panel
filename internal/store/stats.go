package store

import (
	"context"
	"fmt"
	"time"
)

// Единицы агрегации.
const (
	StepMinute = "minute"
	StepHour   = "hour"
	StepDay    = "day"
)

// Области учёта.
const (
	ScopeClient = "client"
	ScopeNode   = "node"
)

// TrafficPoint — сумма трафика за интервал.
type TrafficPoint struct {
	Bucket  int64
	RxBytes int64
	TxBytes int64
}

// AddTraffic прибавляет трафик к интервалу (идемпотентно по ключу).
func (s *Store) AddTraffic(ctx context.Context, step, scope string, refID, bucket, rx, tx int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO traffic_point(step, scope, ref_id, bucket, rx_bytes, tx_bytes)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(step, scope, ref_id, bucket) DO UPDATE SET
			rx_bytes = rx_bytes + excluded.rx_bytes,
			tx_bytes = tx_bytes + excluded.tx_bytes`,
		step, scope, refID, bucket, rx, tx)
	return err
}

// TruncateBucket приводит время к началу интервала.
func TruncateBucket(t time.Time, step string) int64 {
	t = t.UTC()
	switch step {
	case StepDay:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Unix()
	case StepHour:
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.UTC).Unix()
	default:
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC).Unix()
	}
}

// TrafficSeries возвращает ряды по ссылкам за период.
func (s *Store) TrafficSeries(ctx context.Context, step, scope string, refIDs []int64, from, to int64) (map[int64][]TrafficPoint, error) {
	query := `SELECT ref_id, bucket, rx_bytes, tx_bytes FROM traffic_point
		WHERE step = ? AND scope = ? AND bucket >= ? AND bucket <= ?`
	args := []any{step, scope, from, to}
	if len(refIDs) > 0 {
		placeholders := ""
		for i, id := range refIDs {
			if i > 0 {
				placeholders += ","
			}
			placeholders += "?"
			args = append(args, id)
		}
		query += " AND ref_id IN (" + placeholders + ")"
	}
	query += " ORDER BY bucket"

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]TrafficPoint{}
	for rows.Next() {
		var refID int64
		var p TrafficPoint
		if err := rows.Scan(&refID, &p.Bucket, &p.RxBytes, &p.TxBytes); err != nil {
			return nil, err
		}
		out[refID] = append(out[refID], p)
	}
	return out, rows.Err()
}

// TrafficTotal возвращает сумму по ссылке за период.
func (s *Store) TrafficTotal(ctx context.Context, step, scope string, refID, from, to int64) (rx, tx int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0)
		FROM traffic_point WHERE step = ? AND scope = ? AND ref_id = ? AND bucket >= ? AND bucket <= ?`,
		step, scope, refID, from, to).Scan(&rx, &tx)
	return rx, tx, err
}

// TrafficTotals возвращает суммарный трафик по области за период (все ref_id).
// Нужен для карточек «всего», которые не должны ограничиваться top-N.
func (s *Store) TrafficTotals(ctx context.Context, step, scope string, from, to int64) (rx, tx int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0)
		FROM traffic_point WHERE step = ? AND scope = ? AND bucket >= ? AND bucket <= ?`,
		step, scope, from, to).Scan(&rx, &tx)
	return rx, tx, err
}

// PruneClientStats удаляет старые срезы client_stat. Для UI нужен только
// последний срез по профилю, но таблица растёт на строку в минуту на профиль.
func (s *Store) PruneClientStats(ctx context.Context, before int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM client_stat WHERE at < ?`, before)
	return err
}

// TopTraffic возвращает ссылки с наибольшим трафиком за период.
func (s *Store) TopTraffic(ctx context.Context, step, scope string, from, to int64, limit int) ([]TrafficPoint, []int64, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ref_id, SUM(rx_bytes) AS rx, SUM(tx_bytes) AS tx
		FROM traffic_point WHERE step = ? AND scope = ? AND bucket >= ? AND bucket <= ?
		GROUP BY ref_id ORDER BY (SUM(rx_bytes) + SUM(tx_bytes)) DESC LIMIT ?`,
		step, scope, from, to, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var points []TrafficPoint
	var ids []int64
	for rows.Next() {
		var id int64
		var p TrafficPoint
		if err := rows.Scan(&id, &p.RxBytes, &p.TxBytes); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		points = append(points, p)
	}
	return points, ids, rows.Err()
}

// RollupTraffic сворачивает минуты в часы и часы в сутки за указанный интервал.
//
// Границы расширяются до полных корзин: окно в 3 часа не должно пересчитывать
// часовую корзину только по последним минутам. Иначе каждый следующий rollup
// затирает ранее посчитанную сумму всё более коротким хвостом.
func (s *Store) RollupTraffic(ctx context.Context, fromMinute, toMinute int64) error {
	if toMinute < fromMinute {
		return nil
	}
	for _, pair := range [][2]string{{StepMinute, StepHour}, {StepHour, StepDay}} {
		src, dst := pair[0], pair[1]
		var srcFrom, srcTo int64
		switch dst {
		case StepHour:
			srcFrom = (fromMinute / 3600) * 3600
			srcTo = ((toMinute / 3600) + 1) * 3600
		default:
			srcFrom = (fromMinute / 86400) * 86400
			srcTo = ((toMinute / 86400) + 1) * 86400
		}
		for _, scope := range []string{ScopeClient, ScopeNode} {
			query := fmt.Sprintf(`INSERT INTO traffic_point(step, scope, ref_id, bucket, rx_bytes, tx_bytes)
				SELECT ?, scope, ref_id, (bucket / %d) * %d, SUM(rx_bytes), SUM(tx_bytes)
				FROM traffic_point
				WHERE step = ? AND scope = ? AND bucket >= ? AND bucket < ?
				GROUP BY scope, ref_id, (bucket / %d) * %d
				ON CONFLICT(step, scope, ref_id, bucket) DO UPDATE SET
					rx_bytes = excluded.rx_bytes, tx_bytes = excluded.tx_bytes`,
				period(dst), period(dst), period(dst), period(dst))
			if _, err := s.db.ExecContext(ctx, query, dst, src, scope, srcFrom, srcTo); err != nil {
				return err
			}
		}
	}
	return nil
}

func period(step string) int64 {
	switch step {
	case StepDay:
		return 86400
	case StepHour:
		return 3600
	default:
		return 60
	}
}

// PruneTraffic удаляет старые точки согласно срокам хранения.
func (s *Store) PruneTraffic(ctx context.Context, minuteKeep, hourKeep int64) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM traffic_point WHERE step = ? AND bucket < ?`, StepMinute, minuteKeep); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM traffic_point WHERE step = ? AND bucket < ?`, StepHour, hourKeep)
	return err
}

// LastCounter хранит последние абсолютные значения счётчика, чтобы считать дельты.
type LastCounter struct {
	Rx int64
	Tx int64
}

// Counters читает сохранённые счётчики.
func (s *Store) Counters(ctx context.Context, scope string) (map[int64]LastCounter, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ref_id, rx_bytes, tx_bytes FROM traffic_counter WHERE scope = ?`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]LastCounter{}
	for rows.Next() {
		var id int64
		var c LastCounter
		if err := rows.Scan(&id, &c.Rx, &c.Tx); err != nil {
			return nil, err
		}
		out[id] = c
	}
	return out, rows.Err()
}

// SaveCounter запоминает абсолютные значения счётчика.
func (s *Store) SaveCounter(ctx context.Context, scope string, refID, rx, tx int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO traffic_counter(scope, ref_id, rx_bytes, tx_bytes, updated_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(scope, ref_id) DO UPDATE SET rx_bytes = excluded.rx_bytes,
			tx_bytes = excluded.tx_bytes, updated_at = excluded.updated_at`,
		scope, refID, rx, tx, time.Now().Unix())
	return err
}
