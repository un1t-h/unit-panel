import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, errorText, type StatsTop, type StatusItem } from '../api';
import { t } from '../i18n';

type Period = '24h' | '7d' | '30d';

type Series = { ref_id: number; points: [number, number, number][] };

const periods: { id: Period; hours: number; label: string }[] = [
  { id: '24h', hours: 24, label: '24 часа' },
  { id: '7d', hours: 24 * 7, label: '7 дней' },
  { id: '30d', hours: 24 * 30, label: '30 дней' },
];

export default function Statistics() {
  const [period, setPeriod] = useState<Period>('24h');
  const [series, setSeries] = useState<Series[]>([]);
  const [top, setTop] = useState<StatsTop | null>(null);
  const [status, setStatus] = useState<StatusItem[]>([]);
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState<Date | null>(null);

  const hours = periods.find((p) => p.id === period)?.hours ?? 24;

  const load = useCallback(async () => {
    const to = Math.floor(Date.now() / 1000);
    const from = to - hours * 3600;
    try {
      const [s, tp, st] = await Promise.all([
        api.get<{ series: Series[] }>(`/api/stats/series?from=${from}&to=${to}`),
        api.get<StatsTop>(`/api/stats/top?from=${from}&to=${to}&limit=10`),
        api.get<{ clients: StatusItem[] }>('/api/stats/status'),
      ]);
      setSeries(s.series ?? []);
      setTop(tp);
      setStatus(st.clients ?? []);
      setUpdated(new Date());
      setError('');
    } catch (e) {
      setError(errorText(e));
    }
  }, [hours]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 30000);
    return () => window.clearInterval(id);
  }, [load]);

  const chart = useMemo(() => buildChart(series), [series]);
  const online = status.filter((s) => s.online).length;

  return (
    <div className="stack">
      <div className="row between">
        <div>
          <h1>{t('stats.title')}</h1>
          <p className="muted small">
            {updated ? `${t('overview.updated')} ${updated.toLocaleTimeString()}` : ' '}
            <span className="badge live">
              <span className="live-dot" /> live
            </span>
          </p>
        </div>
        <div className="tabs">
          {periods.map((p) => (
            <button
              key={p.id}
              className={period === p.id ? 'tab active' : 'tab'}
              onClick={() => setPeriod(p.id)}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {error && <p className="error">{error}</p>}

      <div className="cards-row">
        <div className="card stat">
          <span className="muted small">{t('stats.rx')}</span>
          <strong>{fmtBytes(top?.total_rx ?? 0)}</strong>
        </div>
        <div className="card stat">
          <span className="muted small">{t('stats.tx')}</span>
          <strong>{fmtBytes(top?.total_tx ?? 0)}</strong>
        </div>
        <div className="card stat">
          <span className="muted small">{t('stats.online')}</span>
          <strong>
            {online} / {status.length}
          </strong>
        </div>
      </div>

      <div className="card">
        <div className="row between">
          <h2>{t('stats.traffic')}</h2>
          <div className="legend">
            <span className="legend-dot rx" /> RX
            <span className="legend-dot tx" /> TX
          </div>
        </div>
        {chart.count === 0 ? (
          <p className="muted">{t('stats.empty')}</p>
        ) : (
          <svg viewBox="0 0 800 220" className="chart" role="img" aria-label="traffic">
            <defs>
              <linearGradient id="grad-rx" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.4" />
                <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
              </linearGradient>
              <linearGradient id="grad-tx" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="var(--ok)" stopOpacity="0.3" />
                <stop offset="100%" stopColor="var(--ok)" stopOpacity="0.02" />
              </linearGradient>
            </defs>
            <path d={chart.txArea} fill="url(#grad-tx)" stroke="none" />
            <path d={chart.rxArea} fill="url(#grad-rx)" stroke="none" />
            <polyline points={chart.txLine} fill="none" stroke="var(--ok)" strokeWidth="1.5" />
            <polyline
              points={chart.rxLine}
              fill="none"
              stroke="var(--accent)"
              strokeWidth="2"
            />
            {chart.ticks.map((tk) => (
              <g key={tk.x}>
                <line x1={tk.x} y1={12} x2={tk.x} y2={190} stroke="var(--border)" strokeWidth="1" />
                <text x={tk.x} y={208} fontSize="11" fill="var(--fg-muted)" textAnchor="middle">
                  {tk.label}
                </text>
              </g>
            ))}
            <text x="4" y="12" fontSize="11" fill="var(--fg-muted)">
              {fmtBytes(chart.max)}
            </text>
          </svg>
        )}
        <p className="muted small">{t('stats.step', { step: stepLabel(top?.step ?? 'minute') })}</p>
      </div>

      <div className="card">
        <h2>{t('stats.top')}</h2>
        {(top?.top ?? []).length === 0 ? (
          <p className="muted">{t('stats.empty')}</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>#</th>
                <th>{t('stats.client')}</th>
                <th>{t('stats.rx')}</th>
                <th>{t('stats.tx')}</th>
                <th>{t('stats.total')}</th>
              </tr>
            </thead>
            <tbody>
              {(top?.top ?? []).map((item, i) => {
                const total = item.rx_bytes + item.tx_bytes;
                const max = Math.max(...(top?.top ?? []).map((x) => x.rx_bytes + x.tx_bytes), 1);
                return (
                  <tr key={item.ref_id}>
                    <td>{i + 1}</td>
                    <td>{item.name}</td>
                    <td>{fmtBytes(item.rx_bytes)}</td>
                    <td>{fmtBytes(item.tx_bytes)}</td>
                    <td>
                      <div className="bar">
                        <span style={{ width: `${Math.round((total / max) * 100)}%` }} />
                      </div>
                      <span className="small">{fmtBytes(total)}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>{t('stats.connections')}</h2>
        {status.length === 0 ? (
          <p className="muted">{t('stats.no_clients')}</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('stats.client')}</th>
                <th>{t('stats.address')}</th>
                <th>{t('stats.state')}</th>
                <th>{t('stats.handshake')}</th>
                <th>{t('stats.24h')}</th>
              </tr>
            </thead>
            <tbody>
              {status.map((s) => (
                <tr key={s.profile_id}>
                  <td>{s.client}</td>
                  <td className="mono small">{s.address}</td>
                  <td>
                    <span className={`badge ${s.online ? 'ok' : 'info'}`}>
                      {s.online ? t('stats.online_now') : t('stats.offline_now')}
                    </span>
                  </td>
                  <td className="small">
                    {s.last_handshake ? new Date(s.last_handshake).toLocaleString() : '—'}
                  </td>
                  <td className="small">
                    ↓ {fmtBytes(s.rx_bytes_24h)} · ↑ {fmtBytes(s.tx_bytes_24h)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function stepLabel(step: string): string {
  if (step === 'day') return 'сутки';
  if (step === 'hour') return 'час';
  return 'минута';
}

function buildChart(series: Series[]) {
  const rx = new Map<number, number>();
  const tx = new Map<number, number>();
  for (const s of series) {
    for (const [ts, r, x] of s.points) {
      rx.set(ts, (rx.get(ts) ?? 0) + r);
      tx.set(ts, (tx.get(ts) ?? 0) + x);
    }
  }
  const buckets = [...new Set([...rx.keys(), ...tx.keys()])].sort((a, b) => a - b);
  if (buckets.length === 0) {
    return {
      count: 0,
      rxLine: '',
      rxArea: '',
      txLine: '',
      txArea: '',
      max: 0,
      ticks: [] as { x: number; label: string }[],
    };
  }

  const max = Math.max(...buckets.map((ts) => Math.max(rx.get(ts) ?? 0, tx.get(ts) ?? 0)), 1);
  const w = 760;
  const h = 170;
  const stepX = buckets.length > 1 ? w / (buckets.length - 1) : w;
  const xy = (m: Map<number, number>) =>
    buckets.map((ts, i) => {
      const x = 20 + i * stepX;
      const y = 12 + h - ((m.get(ts) ?? 0) / max) * h;
      return [x, y] as const;
    });
  const line = (m: Map<number, number>) =>
    xy(m)
      .map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`)
      .join(' ');
  const area = (m: Map<number, number>) => {
    const pts = xy(m);
    return `M ${pts[0]![0]},${12 + h} L ${pts
      .map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`)
      .join(' L ')} L ${pts[pts.length - 1]![0]},${12 + h} Z`;
  };

  const ticks: { x: number; label: string }[] = [];
  const count = Math.min(6, buckets.length);
  for (let i = 0; i < count; i++) {
    const idx = Math.floor((i * (buckets.length - 1)) / Math.max(1, count - 1));
    const b = buckets[idx]!;
    ticks.push({
      x: 20 + idx * stepX,
      label: new Date(b * 1000).toLocaleString(undefined, {
        day: '2-digit',
        month: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
      }),
    });
  }
  return {
    count: buckets.length,
    rxLine: line(rx),
    rxArea: area(rx),
    txLine: line(tx),
    txArea: area(tx),
    max,
    ticks,
  };
}

function fmtBytes(v: number): string {
  if (!v) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0;
  let n = v;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}
