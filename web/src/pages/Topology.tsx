import { useCallback, useEffect, useState } from 'react';
import {
  api,
  errorText,
  type ChainItem,
  type ClientExit,
  type ExitHealth,
  type ExitSample,
  type LinkItem,
  type NodeItem,
} from '../api';
import { t } from '../i18n';
import TopologyGraph from '../components/TopologyGraph';

type Topology = {
  nodes: NodeItem[];
  links: LinkItem[];
  chains: ChainItem[];
  exit_health: ExitHealth[];
  client_exits: ClientExit[];
};

type HistoryPeriod = '6h' | '24h';

const historyHours: Record<HistoryPeriod, number> = { '6h': 6, '24h': 24 };

export default function TopologyPage() {
  const [data, setData] = useState<Topology>({
    nodes: [],
    links: [],
    chains: [],
    exit_health: [],
    client_exits: [],
  });
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [history, setHistory] = useState<ExitSample[]>([]);
  const [period, setPeriod] = useState<HistoryPeriod>('6h');
  const [selectedLink, setSelectedLink] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.get<Topology>('/api/topology');
      setData({
        nodes: res.nodes ?? [],
        links: res.links ?? [],
        chains: res.chains ?? [],
        exit_health: res.exit_health ?? [],
        client_exits: res.client_exits ?? [],
      });
      setError('');
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 10000);
    return () => window.clearInterval(id);
  }, [load]);

  useEffect(() => {
    const loadHistory = async () => {
      const to = Math.floor(Date.now() / 1000);
      const from = to - historyHours[period] * 3600;
      try {
        const res = await api.get<{ samples: ExitSample[] }>(
          `/api/exits/history?from=${from}&to=${to}`,
        );
        setHistory(res.samples ?? []);
      } catch {
        /* история не критична */
      }
    };
    void loadHistory();
    const id = window.setInterval(() => void loadHistory(), 30000);
    return () => window.clearInterval(id);
  }, [period]);

  const removeLink = async (id: number) => {
    if (!window.confirm(t('topology.link_remove_confirm'))) return;
    try {
      await api.del(`/api/links/${id}`);
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="stack">
      <div className="row between">
        <h1>{t('topology.title')}</h1>
        <button className="primary" onClick={() => setCreating(!creating)}>
          {t('topology.add_link')}
        </button>
      </div>

      {error && <p className="error">{error}</p>}

      <div className="card">
        <h2>{t('topology.nodes')}</h2>
        <div className="row gap">
          {data.nodes.map((n) => (
            <span key={n.id} className={`node-chip ${n.online ? 'online' : 'offline'}`}>
              <strong>{n.name}</strong>
              <span className="muted small">{n.roles.join(' · ')}</span>
            </span>
          ))}
          {data.nodes.length === 0 && <p className="muted">{t('topology.no_nodes')}</p>}
        </div>
      </div>

      <div className="card graph-card">
        <div className="row between">
          <div>
            <h2>{t('topology.graph')}</h2>
            <p className="muted small">{t('topology.graph_subtitle')}</p>
          </div>
          <span className="badge live">
            <span className="live-dot" /> live
          </span>
        </div>
        <TopologyGraph
          nodes={data.nodes}
          links={data.links}
          chains={data.chains}
          health={data.exit_health}
          assignments={data.client_exits}
          selectedLink={selectedLink}
          onSelectLink={setSelectedLink}
        />
        {selectedLink !== null && (
          <SelectedLink
            link={data.links.find((l) => l.id === selectedLink)}
            chain={data.chains.find((c) => c.links.includes(selectedLink))}
            health={data.exit_health.find((h) => h.link_id === selectedLink)}
            clients={data.client_exits.filter((a) => a.link_id === selectedLink).length}
            onClear={() => setSelectedLink(null)}
          />
        )}
      </div>

      <div className="card">
        <div className="row between">
          <div>
            <h2>{t('topology.analytics')}</h2>
            <p className="muted small">{t('topology.analytics_hint')}</p>
          </div>
          <div className="row gap">
            <div className="tabs">
              {(Object.keys(historyHours) as HistoryPeriod[]).map((p) => (
                <button
                  key={p}
                  className={period === p ? 'tab active' : 'tab'}
                  onClick={() => setPeriod(p)}
                >
                  {p === '6h' ? t('topology.period.6h') : t('topology.period.24h')}
                </button>
              ))}
            </div>
            <button className="ghost small" onClick={() => exportHistory(data.links, history)}>
              {t('topology.export_csv')}
            </button>
          </div>
        </div>
        <div className="exit-chart-grid">
          {data.links.map((link) => (
            <ExitChart
              key={link.id}
              link={link}
              health={data.exit_health.find((h) => h.link_id === link.id)}
              samples={history.filter((s) => s.link_id === link.id)}
              clients={data.client_exits.filter((a) => a.link_id === link.id).length}
              selected={selectedLink === link.id}
              onSelect={() => setSelectedLink(link.id)}
            />
          ))}
        </div>
      </div>

      {creating && (
        <CreateLink
          nodes={data.nodes}
          onCancel={() => setCreating(false)}
          onDone={() => {
            setCreating(false);
            void load();
          }}
        />
      )}

      <div className="card">
        <h2>{t('topology.links')}</h2>
        {data.links.length === 0 ? (
          <p className="muted">{t('topology.no_links')}</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('topology.name')}</th>
                <th>{t('topology.path')}</th>
                <th>{t('topology.endpoint')}</th>
                <th>{t('topology.state')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.links.map((l) => (
                <tr key={l.id}>
                  <td>{l.name}</td>
                  <td className="mono small">
                    {l.entry_name} → {l.exit_name}
                  </td>
                  <td className="mono small">
                    {l.endpoint} · {l.username}
                  </td>
                  <td>
                    <span className={`badge ${l.state === 'active' ? 'ok' : 'info'}`}>
                      {l.state}
                    </span>
                  </td>
                  <td>
                    <button className="ghost small" onClick={() => void removeLink(l.id)}>
                      {t('topology.remove')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>{t('topology.chains')}</h2>
        {data.chains.length === 0 ? (
          <p className="muted">{t('topology.no_chains')}</p>
        ) : (
          <div className="stack">
            {data.chains.map((c) => (
              <ChainRow
                key={c.id}
                chain={c}
                chains={data.chains}
                links={data.links}
                health={data.exit_health}
                assignments={data.client_exits}
                samples={history}
                onChanged={load}
                onError={setError}
              />
            ))}
          </div>
        )}
        {data.links.length > 0 && (
          <CreateChain links={data.links} chains={data.chains} onDone={load} onError={setError} />
        )}
      </div>

      <p className="muted small">{t('topology.hint')}</p>
    </div>
  );
}

function exportHistory(links: LinkItem[], samples: ExitSample[]) {
  const names = new Map(links.map((l) => [l.id, `${l.name} (${l.entry_name} → ${l.exit_name})`]));
  const header = 'link,time,download_kbps,rtt_ms,cpu_percent,load1\n';
  const rows = samples
    .map((s) => {
      const name = `"${(names.get(s.link_id) ?? String(s.link_id)).replaceAll('"', '""')}"`;
      return `${name},${new Date(s.at * 1000).toISOString()},${s.download_kbps},${s.rtt_ms},${s.cpu_percent.toFixed(2)},${s.load1.toFixed(2)}`;
    })
    .join('\n');
  const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `vpnpanel-exits-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}

function SelectedLink({
  link,
  chain,
  health,
  clients,
  onClear,
}: {
  link?: LinkItem;
  chain?: ChainItem;
  health?: ExitHealth;
  clients: number;
  onClear: () => void;
}) {
  if (!link) return null;
  const meta = chain?.link_meta?.find((m) => m.link_id === link.id);
  return (
    <div className="graph-detail">
      <div className="row between">
        <div>
          <strong>{link.name}</strong>
          <div className="muted small mono">
            {link.entry_name} → {link.exit_name} · {link.endpoint}
          </div>
        </div>
        <button className="ghost small" onClick={onClear}>
          {t('app.close')}
        </button>
      </div>
      <div className="row gap wrap">
        <span className={`badge ${health?.error ? 'error' : health ? 'ok' : 'info'}`}>
          {health?.error ? t('topology.exit.down') : t('topology.graph_online')}
        </span>
        <span className="muted small">
          {t('topology.exit.clients', { n: clients })}
          {meta ? ` · ${t('topology.exit.weight')}: ${meta.weight}` : ''}
        </span>
        {health && !health.error && (
          <span className="muted small">
            {Math.round(health.download_kbps / 1000)} Mbps · {health.rtt_ms} ms · CPU{' '}
            {Math.round(health.cpu_percent)}%
          </span>
        )}
      </div>
    </div>
  );
}

function ExitChart({
  link,
  health,
  samples,
  clients,
  selected,
  onSelect,
}: {
  link: LinkItem;
  health?: ExitHealth;
  samples: ExitSample[];
  clients: number;
  selected: boolean;
  onSelect: () => void;
}) {
  const points = downsample(samples, 180);
  const max = Math.max(...points.map((s) => s.download_kbps), 1);
  const w = 520;
  const h = 142;
  const step = w / Math.max(1, points.length - 1);
  const xy = points.map((s, i) => {
    const x = i * step;
    const y = h - (s.download_kbps / max) * (h - 12) - 2;
    return [x, y] as const;
  });
  const line = xy.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const area =
    xy.length > 0
      ? `M 0,${h} L ${line.replaceAll(' ', ' L ')} L ${w},${h} Z`
      : '';
  const last = points[points.length - 1];
  return (
    <button
      type="button"
      className={`exit-chart ${selected ? 'selected' : ''}`}
      onClick={onSelect}
    >
      <div className="row between">
        <div>
          <strong>{link.name}</strong>
          <div className="muted small">→ {link.exit_name}</div>
        </div>
        <span className={`badge ${health?.error ? 'error' : health ? 'ok' : 'info'}`}>
          {health?.error ? t('topology.exit.down') : `${Math.round((health?.download_kbps ?? 0) / 1000)} Mbps`}
        </span>
      </div>
      {points.length < 2 ? (
        <p className="muted small">{t('topology.analytics_empty')}</p>
      ) : (
        <svg viewBox={`0 0 ${w} ${h}`} className="exit-chart-svg" role="img" aria-label="throughput">
          <defs>
            <linearGradient id={`exit-grad-${link.id}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.35" />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
            </linearGradient>
          </defs>
          <path d={area} fill={`url(#exit-grad-${link.id})`} stroke="none" />
          <polyline points={line} fill="none" stroke="var(--accent)" strokeWidth="2" />
        </svg>
      )}
      <div className="row between muted small">
        <span>{t('topology.exit.clients', { n: clients })}</span>
        <span>
          {last ? `${Math.round(last.download_kbps / 1000)} Mbps · ${last.rtt_ms} ms` : ''}
          {health && !health.error ? ` · CPU ${Math.round(health.cpu_percent)}%` : ''}
        </span>
      </div>
    </button>
  );
}

function downsample(samples: ExitSample[], limit: number): ExitSample[] {
  if (samples.length <= limit) return samples;
  const step = Math.ceil(samples.length / limit);
  return samples.filter((_, i) => i % step === 0);
}

function ChainRow({
  chain,
  chains,
  links,
  health,
  assignments,
  samples,
  onChanged,
  onError,
}: {
  chain: ChainItem;
  chains: ChainItem[];
  links: LinkItem[];
  health: ExitHealth[];
  assignments: ClientExit[];
  samples: ExitSample[];
  onChanged: () => Promise<void>;
  onError: (s: string) => void;
}) {
  const meta = chain.link_meta ?? chain.links.map((id, i) => ({
    link_id: id,
    position: i,
    weight: 1,
    enabled: true,
  }));
  const [addID, setAddID] = useState(0);

  const update = async (patch: Record<string, unknown>) => {
    try {
      await api.put(`/api/chains/${chain.id}`, {
        mode: chain.mode,
        on_failure: chain.on_failure,
        backup_chain_id: chain.backup_chain_id ?? 0,
        balance: chain.balance ?? false,
        ...patch,
      });
      await onChanged();
    } catch (e) {
      onError(errorText(e));
    }
  };

  const setLinks = (next: typeof meta) =>
    update({
      links: next.map((m, i) => ({ link_id: m.link_id, weight: m.weight, enabled: m.enabled, position: i })),
    });

  const toggleExit = (linkID: number) =>
    setLinks(meta.map((m) => (m.link_id === linkID ? { ...m, enabled: !m.enabled } : m)));

  const changeWeight = (linkID: number, weight: number) =>
    setLinks(meta.map((m) => (m.link_id === linkID ? { ...m, weight } : m)));

  const removeExit = (linkID: number) => {
    if (meta.length <= 1) {
      onError(t('topology.exits.last'));
      return;
    }
    void setLinks(meta.filter((m) => m.link_id !== linkID));
  };

  const addable = links.filter(
    (l) => l.entry_node_id === chain.entry_node_id && !meta.some((m) => m.link_id === l.id),
  );

  const addExit = () => {
    if (!addID) return;
    void setLinks([...meta, { link_id: addID, position: meta.length, weight: 1, enabled: true }]);
    setAddID(0);
  };

  const healthFor = (linkID: number) => health.find((h) => h.link_id === linkID);
  const linkName = (linkID: number) => links.find((l) => l.id === linkID)?.name ?? `#${linkID}`;
  const linkExit = (linkID: number) => links.find((l) => l.id === linkID)?.exit_name ?? '';

  // Резервом может быть цепочка с тем же входным узлом и другим выходным.
  const backupOptions = chains.filter(
    (c) => c.id !== chain.id && c.entry_node_id === chain.entry_node_id && c.exit_node_id !== chain.exit_node_id,
  );

  return (
    <div className="profile">
      <div className="row between">
        <div>
          <strong>{chain.name}</strong>
          <div className="muted small">
            {t('topology.chain_links', { n: meta.filter((m) => m.enabled).length })}
          </div>
        </div>
        <div className="row gap">
          {chain.active && <span className="badge ok">{t('topology.active')}</span>}
          {chain.balance && <span className="badge info">{t('topology.balance.on')}</span>}
          <span className={`badge ${chain.on_failure === 'fail-open' ? 'warning' : 'ok'}`}>
            {chain.on_failure}
          </span>
        </div>
      </div>

      <div className="row gap wrap">
        <label className="field inline-field">
          <span className="label">{t('topology.mode')}</span>
          <select value={chain.mode} onChange={(e) => void update({ mode: e.target.value })}>
            <option value="blocked-only">{t('topology.mode.blocked')}</option>
            <option value="ru-direct">{t('topology.mode.ru')}</option>
          </select>
        </label>
        <label className="field inline-field">
          <span className="label">{t('topology.on_failure')}</span>
          <select value={chain.on_failure} onChange={(e) => void update({ on_failure: e.target.value })}>
            <option value="fail-closed">{t('topology.fail_closed')}</option>
            <option value="fail-open">{t('topology.fail_open')}</option>
          </select>
        </label>
        <label className="field inline-field">
          <span className="label">{t('topology.backup')}</span>
          <select
            value={chain.backup_chain_id ?? 0}
            onChange={(e) => void update({ backup_chain_id: Number(e.target.value) })}
          >
            <option value={0}>{t('topology.backup.none')}</option>
            {backupOptions.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </label>
        <label className="checkbox inline-check">
          <input
            type="checkbox"
            checked={chain.balance ?? false}
            onChange={(e) => void update({ balance: e.target.checked })}
          />
          <span>{t('topology.balance')}</span>
        </label>
      </div>

      <div className="stack">
        {meta.map((m) => {
          const h = healthFor(m.link_id);
          const down = !!h?.error;
          return (
            <div key={m.link_id} className={`exit-row ${m.enabled ? '' : 'disabled'}`}>
              <label className="checkbox">
                <input type="checkbox" checked={m.enabled} onChange={() => void toggleExit(m.link_id)} />
                <span>
                  <strong>{linkName(m.link_id)}</strong>
                  <span className="muted small"> → {linkExit(m.link_id)}</span>
                </span>
              </label>
              <span className={`badge ${down ? 'error' : h ? 'ok' : 'info'}`}>
                {down
                  ? t('topology.exit.down')
                  : h
                    ? `${Math.round(h.download_kbps / 1000)} Mbps · ${h.rtt_ms} ms`
                    : t('topology.exit.nodata')}
              </span>
              <span className="muted small">
                {t('topology.exit.clients', {
                  n: assignments.filter((a) => a.link_id === m.link_id).length,
                })}
              </span>
              <ExitSpark samples={samples.filter((s) => s.link_id === m.link_id)} />
              {h && !down && (
                <span className="muted small">
                  CPU {Math.round(h.cpu_percent)}% · load {h.load1.toFixed(2)}
                </span>
              )}
              {down && <span className="muted small mono">{h?.error}</span>}
              <label className="field inline-field">
                <span className="label">{t('topology.exit.weight')}</span>
                <input
                  type="number"
                  min={1}
                  max={100}
                  defaultValue={m.weight}
                  onBlur={(e) => {
                    const w = Number(e.target.value);
                    if (w > 0 && w !== m.weight) void changeWeight(m.link_id, w);
                  }}
                />
              </label>
              <button className="ghost small" onClick={() => void removeExit(m.link_id)}>
                {t('topology.exit.remove')}
              </button>
            </div>
          );
        })}
      </div>

      {addable.length > 0 && (
        <div className="row gap wrap end">
          <label className="field inline-field">
            <span className="label">{t('topology.exit.add')}</span>
            <select value={addID} onChange={(e) => setAddID(Number(e.target.value))}>
              <option value={0}>{t('topology.exit.choose')}</option>
              {addable.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} → {l.exit_name}
                </option>
              ))}
            </select>
          </label>
          <button className="ghost" disabled={!addID} onClick={addExit}>
            {t('topology.exit.add_button')}
          </button>
        </div>
      )}

      {chain.balance && (
        <p className="muted small">{t('topology.balance_hint')}</p>
      )}
      {chain.backup_chain_id ? <p className="muted small">{t('topology.backup_hint')}</p> : null}
      {chain.on_failure === 'fail-open' && <p className="warn small">{t('topology.fail_open_warn')}</p>}
    </div>
  );
}

function ExitSpark({ samples }: { samples: ExitSample[] }) {
  const points = samples.slice(-72);
  if (points.length < 2) return <span className="muted small">—</span>;
  const max = Math.max(...points.map((s) => s.download_kbps), 1);
  const w = 150;
  const h = 34;
  const step = w / Math.max(1, points.length - 1);
  const poly = points
    .map((s, i) => `${(i * step).toFixed(1)},${(h - (s.download_kbps / max) * (h - 4) - 2).toFixed(1)}`)
    .join(' ');
  const last = points[points.length - 1]!;
  return (
    <svg className="exit-spark" viewBox={`0 0 ${w} ${h}`} role="img" aria-label="throughput">
      <title>{`${Math.round(last.download_kbps / 1000)} Mbps`}</title>
      <polyline points={poly} fill="none" stroke="var(--accent)" strokeWidth="1.6" />
    </svg>
  );
}

function CreateLink({
  nodes,
  onCancel,
  onDone,
}: {
  nodes: NodeItem[];
  onCancel: () => void;
  onDone: () => void;
}) {
  const [name, setName] = useState('');
  const [entry, setEntry] = useState<number>(0);
  const [exit, setExit] = useState<number>(0);
  const [port, setPort] = useState('443');
  const [mode, setMode] = useState<'tun' | 'socks'>('tun');
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const entryNodes = nodes.filter((n) => n.roles.includes('entry') || n.roles.includes('relay'));
  const exitNodes = nodes.filter((n) => n.roles.includes('exit') || n.roles.includes('relay'));

  useEffect(() => {
    if (!entryNodes.some((n) => n.id === entry)) setEntry(entryNodes[0]?.id ?? 0);
    if (!exitNodes.some((n) => n.id === exit)) setExit(exitNodes[0]?.id ?? 0);
  }, [nodes, entry, exit]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.post('/api/links', {
        name,
        entry_node_id: entry,
        exit_node_id: exit,
        port: Number(port) || 443,
        listen_mode: mode,
        allow_private: allowPrivate,
      });
      onDone();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="card" onSubmit={(e) => void submit(e)}>
      <h2>{t('topology.add_link')}</h2>
      <div className="grid two">
        <label className="field">
          <span className="label">{t('topology.name')}</span>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="h-to-b" required />
        </label>
        <label className="field">
          <span className="label">{t('topology.port')}</span>
          <input value={port} onChange={(e) => setPort(e.target.value)} />
        </label>
        <label className="field">
          <span className="label">{t('topology.entry')}</span>
          <select value={entry} onChange={(e) => setEntry(Number(e.target.value))}>
            {entryNodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.address})
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t('topology.exit')}</span>
          <select value={exit} onChange={(e) => setExit(Number(e.target.value))}>
            {exitNodes.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name} ({n.address})
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span className="label">{t('topology.listen_mode')}</span>
          <select value={mode} onChange={(e) => setMode(e.target.value as 'tun' | 'socks')}>
            <option value="tun">{t('topology.listen.tun')}</option>
            <option value="socks">{t('topology.listen.socks')}</option>
          </select>
        </label>
      </div>
      <label className="checkbox">
        <input
          type="checkbox"
          checked={allowPrivate}
          onChange={(e) => setAllowPrivate(e.target.checked)}
        />
        <span>{t('topology.allow_private')}</span>
      </label>
      {entry === exit && entry !== 0 && <p className="warn small">{t('topology.same_node')}</p>}
      {error && <p className="error">{error}</p>}
      <div className="row gap">
        <button className="primary" type="submit" disabled={busy || !name}>
          {busy ? t('app.loading') : t('topology.create')}
        </button>
        <button type="button" className="ghost" onClick={onCancel}>
          {t('app.cancel')}
        </button>
      </div>
    </form>
  );
}

function CreateChain({
  links,
  chains,
  onDone,
  onError,
}: {
  links: LinkItem[];
  chains: ChainItem[];
  onDone: () => Promise<void>;
  onError: (s: string) => void;
}) {
  const [name, setName] = useState('');
  const [linkID, setLinkID] = useState<number>(links[0]?.id ?? 0);
  const [mode, setMode] = useState<'blocked-only' | 'ru-direct'>('blocked-only');
  const [onFailure, setOnFailure] = useState<'fail-closed' | 'fail-open'>('fail-closed');
  const [backupID, setBackupID] = useState(0);

  const link = links.find((l) => l.id === linkID);
  const backupOptions = chains.filter(
    (c) => link && c.entry_node_id === link.entry_node_id && c.exit_node_id !== link.exit_node_id,
  );

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const link = links.find((l) => l.id === linkID);
    if (!link) return;
    try {
      await api.post('/api/chains', {
        name,
        entry_node_id: link.entry_node_id,
        exit_node_id: link.exit_node_id,
        link_ids: [link.id],
        mode,
        on_failure: onFailure,
        backup_chain_id: backupID,
      });
      setName('');
      await onDone();
    } catch (err) {
      onError(errorText(err));
    }
  };

  return (
    <form className="row gap wrap end" onSubmit={(e) => void submit(e)}>
      <label className="field inline-field">
        <span className="label">{t('topology.chain_name')}</span>
        <input value={name} onChange={(e) => setName(e.target.value)} placeholder="main" required />
      </label>
      <label className="field inline-field">
        <span className="label">{t('topology.link')}</span>
        <select value={linkID} onChange={(e) => setLinkID(Number(e.target.value))}>
          {links.map((l) => (
            <option key={l.id} value={l.id}>
              {l.name}
            </option>
          ))}
        </select>
      </label>
      <label className="field inline-field">
        <span className="label">{t('topology.mode')}</span>
        <select value={mode} onChange={(e) => setMode(e.target.value as 'blocked-only' | 'ru-direct')}>
          <option value="blocked-only">{t('topology.mode.blocked')}</option>
          <option value="ru-direct">{t('topology.mode.ru')}</option>
        </select>
      </label>
      <label className="field inline-field">
        <span className="label">{t('topology.on_failure')}</span>
        <select
          value={onFailure}
          onChange={(e) => setOnFailure(e.target.value as 'fail-closed' | 'fail-open')}
        >
          <option value="fail-closed">{t('topology.fail_closed')}</option>
          <option value="fail-open">{t('topology.fail_open')}</option>
        </select>
      </label>
      {backupOptions.length > 0 && (
        <label className="field inline-field">
          <span className="label">{t('topology.backup')}</span>
          <select value={backupID} onChange={(e) => setBackupID(Number(e.target.value))}>
            <option value={0}>{t('topology.backup.none')}</option>
            {backupOptions.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </label>
      )}
      <button className="primary" type="submit" disabled={!name}>
        {t('topology.add_chain')}
      </button>
    </form>
  );
}
