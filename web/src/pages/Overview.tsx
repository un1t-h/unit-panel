import { useEffect, useMemo, useState } from 'react';
import {
  api,
  errorText,
  type EventItem,
  type Me,
  type NodeItem,
  type StatsTop,
  type StatusItem,
  type SystemInfo,
} from '../api';
import { t } from '../i18n';

type Props = {
  me: Me;
};

type Series = { ref_id: number; points: [number, number, number][] };

function modeLabel(mode: string): string {
  return mode === 'node' ? t('overview.mode.node') : t('overview.mode.separate');
}

export default function Overview({ me }: Props) {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [status, setStatus] = useState<StatusItem[]>([]);
  const [top, setTop] = useState<StatsTop | null>(null);
  const [series, setSeries] = useState<Series[]>([]);
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState<Date | null>(null);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [sys, ev, ns, st] = await Promise.all([
          api.get<SystemInfo>('/api/system'),
          api.get<{ items: EventItem[] }>('/api/events?limit=8'),
          api.get<{ nodes: NodeItem[] }>('/api/nodes'),
          api.get<{ clients: StatusItem[] }>('/api/stats/status'),
        ]);
        if (!alive) return;
        setInfo(sys);
        setEvents(ev.items ?? []);
        setNodes(ns.nodes ?? []);
        setStatus(st.clients ?? []);
        setUpdated(new Date());
        setError('');
      } catch (e) {
        if (alive) setError(errorText(e));
      }
    };
    void load();
    const id = window.setInterval(() => void load(), 10000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      const to = Math.floor(Date.now() / 1000);
      const from = to - 24 * 3600;
      try {
        const [tp, s] = await Promise.all([
          api.get<StatsTop>(`/api/stats/top?from=${from}&to=${to}&limit=5`),
          api.get<{ series: Series[] }>(`/api/stats/series?from=${from}&to=${to}`),
        ]);
        if (!alive) return;
        setTop(tp);
        setSeries(s.series ?? []);
      } catch {
        /* график не критичен для остальной страницы */
      }
    };
    void load();
    const id = window.setInterval(() => void load(), 60000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  const onlineNodes = nodes.filter((n) => n.online).length;
  const exitNodes = nodes.filter((n) => n.roles.includes('exit'));
  const onlineExits = exitNodes.filter((n) => n.online).length;
  const onlineClients = status.filter((s) => s.online).length;
  const traffic = (top?.total_rx ?? 0) + (top?.total_tx ?? 0);
  const chart = useMemo(() => buildSpark(series), [series]);

  return (
    <div className="stack">
      <div className="row between hero-row">
        <div>
          <h1>{t('overview.title')}</h1>
          <p className="muted small">
            {t('overview.subtitle')}
            {updated ? ` · ${t('overview.updated')} ${updated.toLocaleTimeString()}` : ''}
          </p>
        </div>
        <span className="badge live">
          <span className="live-dot" /> live
        </span>
      </div>

      {info?.public_warning && !info.tls && <p className="warn">{t('overview.public_warning')}</p>}
      {error && <p className="error">{error}</p>}

      <div className="metric-grid">
        <Metric
          label={t('overview.nodes')}
          value={`${onlineNodes}/${nodes.length}`}
          hint={t('overview.nodes_hint')}
          tone={onlineNodes === nodes.length && nodes.length > 0 ? 'ok' : 'warn'}
        />
        <Metric
          label={t('overview.clients_online')}
          value={`${onlineClients}/${status.length}`}
          hint={t('overview.clients_hint')}
          tone={onlineClients > 0 ? 'ok' : 'info'}
        />
        <Metric
          label={t('overview.traffic_24h')}
          value={fmtBytes(traffic)}
          hint={t('overview.traffic_hint')}
          tone="info"
        />
        <Metric
          label={t('overview.exits')}
          value={`${onlineExits}/${exitNodes.length}`}
          hint={t('overview.exits_hint')}
          tone={onlineExits === exitNodes.length && exitNodes.length > 0 ? 'ok' : 'warn'}
        />
      </div>

      <div className="dashboard-grid">
        <section className="card chart-card">
          <div className="row between">
            <div>
              <h2>{t('overview.traffic_24h')}</h2>
              <p className="muted small">{t('overview.traffic_chart_hint')}</p>
            </div>
            <div className="legend">
              <span className="legend-dot rx" /> RX
              <span className="legend-dot tx" /> TX
            </div>
          </div>
          {chart.points === 0 ? (
            <p className="muted">{t('stats.empty')}</p>
          ) : (
            <svg viewBox="0 0 620 180" className="chart spark" role="img" aria-label="traffic">
              <defs>
                <linearGradient id="ov-rx" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.35" />
                  <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
                </linearGradient>
                <linearGradient id="ov-tx" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--ok)" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="var(--ok)" stopOpacity="0.02" />
                </linearGradient>
              </defs>
              {[0, 1, 2, 3].map((i) => (
                <line
                  key={i}
                  x1="8"
                  y1={16 + i * 40}
                  x2="612"
                  y2={16 + i * 40}
                  stroke="var(--border)"
                  strokeWidth="1"
                />
              ))}
              <path d={chart.txArea} fill="url(#ov-tx)" stroke="none" />
              <path d={chart.rxArea} fill="url(#ov-rx)" stroke="none" />
              <polyline points={chart.txLine} fill="none" stroke="var(--ok)" strokeWidth="1.5" />
              <polyline
                points={chart.rxLine}
                fill="none"
                stroke="var(--accent)"
                strokeWidth="2"
              />
              <text x="8" y="172" fontSize="10" fill="var(--fg-muted)">
                {chart.labels[0]}
              </text>
              <text x="612" y="172" fontSize="10" fill="var(--fg-muted)" textAnchor="end">
                {chart.labels[1]}
              </text>
            </svg>
          )}
        </section>

        <section className="card">
          <h2>{t('overview.system')}</h2>
          <dl className="grid compact">
            <div>
              <dt>{t('overview.version')}</dt>
              <dd>{info?.version ?? '—'}</dd>
            </div>
            <div>
              <dt>{t('overview.mode')}</dt>
              <dd>{info ? modeLabel(info.mode) : '—'}</dd>
            </div>
            <div>
              <dt>{t('overview.listen')}</dt>
              <dd className="mono">{info?.listen ?? '—'}</dd>
            </div>
            <div>
              <dt>{t('overview.tls')}</dt>
              <dd>{info?.tls ? 'TLS' : t('overview.tls_off')}</dd>
            </div>
            <div>
              <dt>{t('overview.schema')}</dt>
              <dd>{info?.schema_version ?? '—'}</dd>
            </div>
            <div>
              <dt>{t('overview.uptime')}</dt>
              <dd>{info ? new Date(info.started_at).toLocaleString() : '—'}</dd>
            </div>
          </dl>
          <div className="security-note">
            <span className="muted small">{t('overview.recovery_left')}</span>
            <strong>{me.recovery_codes_left}</strong>
            <span className="muted small">{t('overview.session_until')}</span>
            <strong>{new Date(me.session_expires_at).toLocaleDateString()}</strong>
          </div>
        </section>
      </div>

      <div className="dashboard-grid">
        <section className="card">
          <h2>{t('stats.top')}</h2>
          {(top?.top ?? []).length === 0 ? (
            <p className="muted">{t('stats.empty')}</p>
          ) : (
            <div className="top-list">
              {(top?.top ?? []).map((item, i) => {
                const total = item.rx_bytes + item.tx_bytes;
                const max = Math.max(...(top?.top ?? []).map((x) => x.rx_bytes + x.tx_bytes), 1);
                return (
                  <div key={item.ref_id} className="top-row">
                    <span className="muted">{i + 1}</span>
                    <span className="top-name">{item.name}</span>
                    <div className="bar">
                      <span style={{ width: `${Math.round((total / max) * 100)}%` }} />
                    </div>
                    <span className="small mono">{fmtBytes(total)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="card">
          <h2>{t('overview.events')}</h2>
          {events.length === 0 ? (
            <p className="muted">{t('overview.no_events')}</p>
          ) : (
            <ul className="events compact">
              {events.map((e) => (
                <li key={e.id}>
                  <span className={`badge ${e.severity}`}>{e.severity}</span>
                  <span>{e.message}</span>
                  <span className="muted small">{new Date(e.at).toLocaleString()}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

function Metric({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: string;
  hint: string;
  tone: 'ok' | 'warn' | 'info';
}) {
  return (
    <div className={`card metric metric-${tone}`}>
      <span className="muted small">{label}</span>
      <strong>{value}</strong>
      <span className="muted small">{hint}</span>
    </div>
  );
}

function buildSpark(series: Series[]) {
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
    return { points: 0, rxLine: '', rxArea: '', txLine: '', txArea: '', labels: ['', ''] };
  }
  const max = Math.max(...buckets.map((ts) => Math.max(rx.get(ts) ?? 0, tx.get(ts) ?? 0)), 1);
  const w = 600;
  const h = 136;
  const x = (i: number) => 10 + (buckets.length > 1 ? (i * w) / (buckets.length - 1) : w / 2);
  const y = (v: number) => 16 + h - (v / max) * h;
  const line = (m: Map<number, number>) =>
    buckets.map((ts, i) => `${x(i).toFixed(1)},${y(m.get(ts) ?? 0).toFixed(1)}`).join(' ');
  const area = (m: Map<number, number>) => {
    const pts = buckets.map((ts, i) => `${x(i).toFixed(1)},${y(m.get(ts) ?? 0).toFixed(1)}`);
    return `M ${x(0).toFixed(1)},${16 + h} L ${pts.join(' L ')} L ${x(buckets.length - 1).toFixed(1)},${16 + h} Z`;
  };
  const fmt = (ts: number) =>
    new Date(ts * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  return {
    points: buckets.length,
    rxLine: line(rx),
    rxArea: area(rx),
    txLine: line(tx),
    txArea: area(tx),
    labels: [fmt(buckets[0]!), fmt(buckets[buckets.length - 1]!)],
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
