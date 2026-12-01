package store

import "context"

// ClientProfileStatus — активный профиль клиента с текущей скоростью.
type ClientProfileStatus struct {
	ProfileID     int64
	ClientID      int64
	NodeID        int64
	ClientName    string
	Label         string
	Address       string
	LastHandshake int64
	RxBytes       int64
	TxBytes       int64
	RxBps         int64
	TxBps         int64
}

// ActiveClientProfiles возвращает профили включённых клиентов и скорости,
// посчитанные по двум последним срезам client_stat.
func (s *Store) ActiveClientProfiles(ctx context.Context) ([]ClientProfileStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id, p.client_id, p.node_id, c.name,
		p.label, p.address FROM profile p JOIN client c ON c.id = p.client_id
		WHERE p.revoked_at IS NULL AND c.enabled = 1 ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClientProfileStatus{}
	index := map[int64]int{}
	for rows.Next() {
		var p ClientProfileStatus
		if err := rows.Scan(&p.ProfileID, &p.ClientID, &p.NodeID, &p.ClientName,
			&p.Label, &p.Address); err != nil {
			return nil, err
		}
		index[p.ProfileID] = len(out)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	samples, err := s.db.QueryContext(ctx, `SELECT profile_id, at, rx_bytes, tx_bytes, handshake_at
		FROM (
			SELECT profile_id, at, rx_bytes, tx_bytes, handshake_at,
				ROW_NUMBER() OVER (PARTITION BY profile_id ORDER BY id DESC) AS rn
			FROM client_stat
		) WHERE rn <= 2 ORDER BY profile_id, at DESC`)
	if err != nil {
		return nil, err
	}
	defer samples.Close()
	latest := map[int64]ClientStat{}
	for samples.Next() {
		var st ClientStat
		if err := samples.Scan(&st.ProfileID, &st.At, &st.RxBytes, &st.TxBytes, &st.HandshakeAt); err != nil {
			return nil, err
		}
		i, ok := index[st.ProfileID]
		if !ok {
			continue
		}
		// Первая строка — последний срез, вторая — предыдущий.
		if _, seen := latest[st.ProfileID]; !seen {
			out[i].LastHandshake = st.HandshakeAt
			out[i].RxBytes = st.RxBytes
			out[i].TxBytes = st.TxBytes
			latest[st.ProfileID] = st
			continue
		}
		p := latest[st.ProfileID]
		if st.At < p.At {
			seconds := float64(p.At - st.At)
			if p.RxBytes >= st.RxBytes {
				out[i].RxBps = int64(float64(p.RxBytes-st.RxBytes) * 8 / seconds)
			}
			if p.TxBytes >= st.TxBytes {
				out[i].TxBps = int64(float64(p.TxBytes-st.TxBytes) * 8 / seconds)
			}
		}
	}
	if err := samples.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
