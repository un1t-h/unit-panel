import { useCallback, useEffect, useState } from 'react';
import { api, errorText, type JobView, type NodeItem, type ProbeReport, type RevisionItem, type ServiceItem } from '../api';
import { t } from '../i18n';

type Props = { onChanged: () => void };

export default function Nodes(_props: Props) {
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [error, setError] = useState('');
  const [wizard, setWizard] = useState(false);
  const [query, setQuery] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ nodes: NodeItem[] }>('/api/nodes');
      setNodes(res.nodes ?? []);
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

  const visibleNodes = nodes.filter((n) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      n.name.toLowerCase().includes(q) ||
      n.address.toLowerCase().includes(q) ||
      n.roles.some((r) => r.includes(q)) ||
      n.os.toLowerCase().includes(q)
    );
  });

  if (wizard) {
    return (
      <AddNode
        onCancel={() => setWizard(false)}
        onDone={() => {
          setWizard(false);
          void load();
        }}
      />
    );
  }

  return (
    <div className="stack">
      <div className="row between">
        <div>
          <h1>{t('nodes.title')}</h1>
          <p className="muted small">{t('nodes.subtitle')}</p>
        </div>
        <div className="row gap clients-toolbar">
          <input
            className="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('nodes.search')}
          />
          <button className="primary" onClick={() => setWizard(true)}>
            {t('nodes.add')}
          </button>
        </div>
      </div>

      {error && <p className="error">{error}</p>}

      <div className="metric-grid">
        <NodeMetric
          label={t('nodes.metric.online')}
          value={`${nodes.filter((n) => n.online).length}/${nodes.length}`}
          hint={t('nodes.metric.online_hint')}
          tone={nodes.length > 0 && nodes.every((n) => n.online) ? 'ok' : 'warn'}
        />
        <NodeMetric
          label={t('nodes.metric.entries')}
          value={String(nodes.filter((n) => n.roles.includes('entry') || n.roles.includes('relay')).length)}
          hint={t('nodes.metric.entries_hint')}
          tone="info"
        />
        <NodeMetric
          label={t('nodes.metric.exits')}
          value={String(nodes.filter((n) => n.roles.includes('exit')).length)}
          hint={t('nodes.metric.exits_hint')}
          tone="info"
        />
        <NodeMetric
          label={t('nodes.metric.errors')}
          value={String(nodes.filter((n) => !n.online && n.status === 'error').length)}
          hint={t('nodes.metric.errors_hint')}
          tone={nodes.some((n) => !n.online && n.status === 'error') ? 'warn' : 'ok'}
        />
      </div>

      {nodes.length === 0 ? (
        <div className="card">
          <p className="muted">{t('nodes.empty')}</p>
        </div>
      ) : visibleNodes.length === 0 ? (
        <div className="card">
          <p className="muted">{t('nodes.not_found')}</p>
        </div>
      ) : (
        <div className="nodes">
          {visibleNodes.map((n) => (
            <NodeCard key={n.id} node={n} onChanged={load} />
          ))}
        </div>
      )}
    </div>
  );
}

function NodeMetric({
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

function statusBadge(node: NodeItem) {
  const cls =
    node.online ? 'ok' : node.status === 'error' ? 'fail' : node.status === 'installing' ? 'warning' : 'info';
  const label = node.online
    ? t('nodes.status.online')
    : node.status === 'installing'
      ? t('nodes.status.installing')
      : node.status === 'error'
        ? t('nodes.status.error')
        : t('nodes.status.offline');
  return <span className={`badge ${cls}`}>{label}</span>;
}

function fmtBytes(v?: number): string {
  if (!v || v <= 0) return '—';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  let i = 0;
  let n = v;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

function NodeCard({ node, onChanged }: { node: NodeItem; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [logs, setLogs] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [confirm, setConfirm] = useState('');
  const [refreshing, setRefreshing] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [checkedAt, setCheckedAt] = useState<number | null>(null);
  const [clientHost, setClientHost] = useState(node.public_address ?? '');
  const [savingHost, setSavingHost] = useState(false);

  const res = node.resources ?? {};

  // Секундомер, пока идёт запрос: видно, что обновление действительно выполняется.
  useEffect(() => {
    if (!refreshing) {
      setElapsed(0);
      return;
    }
    const started = Date.now();
    const id = window.setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 250);
    return () => window.clearInterval(id);
  }, [refreshing]);

  const refreshNode = async () => {
    setRefreshing(true);
    setError('');
    try {
      const out = await api.post<{ node: NodeItem; checked_at: number }>(`/api/nodes/${node.id}/refresh`);
      setCheckedAt(out.checked_at);
      onChanged();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setRefreshing(false);
    }
  };

  const showLogs = async () => {
    setBusy(true);
    setError('');
    try {
      const data = await api.get<{ lines: string }>(
        `/api/nodes/${node.id}/logs?container=vpnpanel-agent&lines=200`,
      );
      setLogs(data.lines || t('nodes.logs_empty'));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    setError('');
    try {
      await api.del(`/api/nodes/${node.id}?confirm_name=${encodeURIComponent(confirm)}`);
      onChanged();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <div className="row between">
        <div>
          <h2 className="tight">{node.name}</h2>
          <p className="muted small mono">
            {node.address}:{node.ssh_port}
          </p>
        </div>
        <div className="row gap">
          {checkedAt !== null && (
            <span className="muted small">
              {t('nodes.refreshed_at', { time: new Date(checkedAt * 1000).toLocaleTimeString() })}
            </span>
          )}
          <button className="ghost small" disabled={refreshing} onClick={() => void refreshNode()}>
            {refreshing ? `${t('nodes.refreshing')} ${elapsed} с` : t('nodes.refresh')}
          </button>
          {statusBadge(node)}
        </div>
      </div>

      <ResourceBars
        cpu={res.cpu_percent ?? 0}
        mem={res.mem_total ? ((res.mem_used ?? 0) / res.mem_total) * 100 : 0}
        disk={res.disk_total ? ((res.disk_used ?? 0) / res.disk_total) * 100 : 0}
      />

      <dl className="grid compact">
        <div>
          <dt>{t('nodes.roles')}</dt>
          <dd>{node.roles.map((r) => t(`nodes.role.${r}` as 'nodes.role.entry')).join(', ') || '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.os')}</dt>
          <dd>{node.os ? `${node.os} · ${node.arch}` : '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.agent')}</dt>
          <dd>{node.agent_version || '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.docker')}</dt>
          <dd>{node.docker_version || '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.cpu')}</dt>
          <dd>{res.cpu_percent !== undefined ? `${res.cpu_percent.toFixed(0)} %` : '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.memory')}</dt>
          <dd>
            {res.mem_total ? `${fmtBytes(res.mem_used)} / ${fmtBytes(res.mem_total)}` : '—'}
          </dd>
        </div>
        <div>
          <dt>{t('nodes.disk')}</dt>
          <dd>
            {res.disk_total ? `${fmtBytes(res.disk_used)} / ${fmtBytes(res.disk_total)}` : '—'}
          </dd>
        </div>
        <div>
          <dt>{t('nodes.last_seen')}</dt>
          <dd>{node.last_seen_at ? new Date(node.last_seen_at).toLocaleString() : '—'}</dd>
        </div>
        <div>
          <dt>{t('nodes.client_host')}</dt>
          <dd className="mono">
            {node.client_host}
            {!node.public_address && <span className="muted small"> · {t('nodes.client_host.auto')}</span>}
          </dd>
        </div>
      </dl>

      <div className="row gap end wrap">
        <label className="field inline-field grow">
          <span className="label">{t('nodes.client_host')}</span>
          <input
            value={clientHost}
            onChange={(e) => setClientHost(e.target.value)}
            placeholder={node.client_host}
          />
        </label>
        <button
          className="ghost small"
          disabled={savingHost || clientHost === (node.public_address ?? '')}
          onClick={async () => {
            setSavingHost(true);
            setError('');
            try {
              await api.patch(`/api/nodes/${node.id}`, { public_address: clientHost });
              onChanged();
            } catch (e) {
              setError(errorText(e));
            } finally {
              setSavingHost(false);
            }
          }}
        >
          {savingHost ? t('app.loading') : t('nodes.client_host.save')}
        </button>
      </div>
      <p className="muted small">{t('nodes.client_host.hint')}</p>

      {node.status_message && <p className="muted small">{node.status_message}</p>}
      {error && <p className="error">{error}</p>}

      <Services nodeId={node.id} onError={setError} />

      {logs !== null && (
        <pre className="logs">{logs}</pre>
      )}

      <div className="row gap">
        <button className="ghost small" disabled={busy} onClick={() => void showLogs()}>
          {t('nodes.logs')}
        </button>
        {!deleting ? (
          <button className="ghost small" onClick={() => setDeleting(true)}>
            {t('nodes.remove')}
          </button>
        ) : (
          <span className="row gap small">
            <input
              className="inline"
              placeholder={node.name}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
            />
            <button className="danger small" disabled={busy || confirm !== node.name} onClick={() => void remove()}>
              {t('nodes.remove_confirm')}
            </button>
            <button className="ghost small" onClick={() => setDeleting(false)}>
              {t('app.cancel')}
            </button>
          </span>
        )}
      </div>
    </div>
  );
}

function ResourceBars({ cpu, mem, disk }: { cpu: number; mem: number; disk: number }) {
  const bars = [
    { key: 'cpu', label: 'CPU', value: cpu },
    { key: 'mem', label: 'RAM', value: mem },
    { key: 'disk', label: 'Disk', value: disk },
  ];
  return (
    <div className="resource-bars">
      {bars.map((b) => (
        <div key={b.key} className="resource-bar" title={`${b.label}: ${Math.round(b.value)}%`}>
          <span className="muted small">{b.label}</span>
          <div className="bar">
            <span
              className={b.value > 90 ? 'danger' : b.value > 70 ? 'warn' : ''}
              style={{ width: `${Math.min(100, Math.max(0, b.value))}%` }}
            />
          </div>
          <span className="muted small">{Math.round(b.value)}%</span>
        </div>
      ))}
    </div>
  );
}

type Step = 'form' | 'progress';

function AddNode({ onCancel, onDone }: { onCancel: () => void; onDone: () => void }) {
  const [step, setStep] = useState<Step>('form');
  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [port, setPort] = useState('22');
  const [user, setUser] = useState('root');
  const [auth, setAuth] = useState<'password' | 'key'>('password');
  const [password, setPassword] = useState('');
  const [key, setKey] = useState('');
  const [roles, setRoles] = useState<string[]>(['entry']);
  const [keepSecret, setKeepSecret] = useState(false);

  const [probe, setProbe] = useState<ProbeReport | null>(null);
  const [fingerprint, setFingerprint] = useState('');
  const [confirmed, setConfirmed] = useState(false);

  const [job, setJob] = useState<JobView | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const body = () => ({
    address,
    ssh_port: Number(port) || 22,
    ssh_user: user,
    ssh_auth: auth,
    ssh_password: auth === 'password' ? password : '',
    ssh_key: auth === 'key' ? key : '',
    host_fingerprint: fingerprint,
  });

  const doProbe = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.post<ProbeReport>('/api/nodes/probe', body());
      if (!res.confirmed && res.fingerprint) {
        setFingerprint(res.fingerprint);
        setProbe(null);
        setConfirmed(false);
        setError(t('nodes.fingerprint_new'));
        return;
      }
      setProbe(res);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const install = async () => {
    setBusy(true);
    setError('');
    try {
      const res = await api.post<{ job_id: string }>('/api/nodes', {
        ...body(),
        name,
        roles,
        keep_ssh_secret: keepSecret,
      });
      setStep('progress');
      void poll(res.job_id);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  const poll = async (id: string) => {
    try {
      const j = await api.get<JobView>(`/api/jobs/${id}`);
      setJob(j);
      if (j.status === 'running') {
        window.setTimeout(() => void poll(id), 900);
      } else {
        setBusy(false);
      }
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  if (step === 'progress') {
    return (
      <div className="stack">
        <h1>{t('nodes.install_title')}</h1>
        <div className="card">
          <div className="row between">
            <strong>{name}</strong>
            <span className={`badge ${job?.status === 'done' ? 'ok' : job?.status === 'failed' ? 'fail' : 'warning'}`}>
              {job?.status === 'done' ? t('nodes.install_done') : job?.status === 'failed' ? t('nodes.install_failed') : t('nodes.installing')}
            </span>
          </div>
          <pre className="logs tall">{job?.log.join('\n') ?? '…'}</pre>
          {job?.error && <p className="error">{job.error}</p>}
          {job?.status !== 'running' && (
            <div className="row gap">
              <button className="primary" onClick={onDone}>
                {t('nodes.to_list')}
              </button>
            </div>
          )}
        </div>
      </div>
    );
  }

  const blockers = probe?.blockers ?? [];
  const canInstall = probe !== null && confirmed && blockers.length === 0 && name.trim() !== '' && !busy;

  return (
    <div className="stack">
      <div className="row between">
        <h1>{t('nodes.add')}</h1>
        <button className="ghost" onClick={onCancel}>
          {t('app.cancel')}
        </button>
      </div>

      <div className="card">
        <div className="grid two">
          <label className="field">
            <span className="label">{t('nodes.name')}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="node-a" />
          </label>
          <label className="field">
            <span className="label">{t('nodes.address')}</span>
            <input value={address} onChange={(e) => setAddress(e.target.value)} placeholder="203.0.113.10" />
          </label>
          <label className="field">
            <span className="label">{t('nodes.port')}</span>
            <input value={port} onChange={(e) => setPort(e.target.value)} />
          </label>
          <label className="field">
            <span className="label">{t('nodes.user')}</span>
            <input value={user} onChange={(e) => setUser(e.target.value)} />
          </label>
        </div>

        <div className="field">
          <span className="label">{t('nodes.auth')}</span>
          <div className="row gap">
            <label className="radio">
              <input
                type="radio"
                checked={auth === 'password'}
                onChange={() => setAuth('password')}
              />
              <span>{t('nodes.auth.password')}</span>
            </label>
            <label className="radio">
              <input type="radio" checked={auth === 'key'} onChange={() => setAuth('key')} />
              <span>{t('nodes.auth.key')}</span>
            </label>
          </div>
        </div>

        {auth === 'password' ? (
          <label className="field">
            <span className="label">{t('nodes.password')}</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
        ) : (
          <label className="field">
            <span className="label">{t('nodes.key')}</span>
            <textarea rows={4} value={key} onChange={(e) => setKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" />
          </label>
        )}

        <div className="field">
          <span className="label">{t('nodes.roles')}</span>
          <div className="row gap">
            {['entry', 'exit', 'relay'].map((role) => (
              <label key={role} className="radio">
                <input
                  type="checkbox"
                  checked={roles.includes(role)}
                  onChange={(e) =>
                    setRoles(e.target.checked ? [...roles, role] : roles.filter((x) => x !== role))
                  }
                />
                <span>{t(`nodes.role.${role}` as 'nodes.role.entry')}</span>
              </label>
            ))}
          </div>
        </div>

        <label className="checkbox">
          <input type="checkbox" checked={keepSecret} onChange={(e) => setKeepSecret(e.target.checked)} />
          <span>{t('nodes.keep_secret')}</span>
        </label>

        {error && <p className="error">{error}</p>}

        <div className="row gap">
          <button className="primary" disabled={busy || !address || !user} onClick={() => void doProbe()}>
            {busy ? t('app.loading') : t('nodes.check')}
          </button>
        </div>
      </div>

      {fingerprint && (
        <div className="card">
          <h2>{t('nodes.fingerprint')}</h2>
          <p className="mono selectable">{fingerprint}</p>
          <p className="muted small">{t('nodes.fingerprint_hint')}</p>
          <label className="checkbox">
            <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
            <span>{t('nodes.fingerprint_confirm')}</span>
          </label>
        </div>
      )}

      {probe?.report && (
        <div className="card">
          <h2>{t('nodes.report')}</h2>
          <dl className="grid compact">
            <div>
              <dt>{t('nodes.os')}</dt>
              <dd>{probe.report.os} {probe.report.os_version} · {probe.report.arch}</dd>
            </div>
            <div>
              <dt>{t('nodes.docker')}</dt>
              <dd>{probe.report.docker ? probe.report.docker_version || 'есть' : t('nodes.will_install')}</dd>
            </div>
            <div>
              <dt>{t('nodes.disk')}</dt>
              <dd>{probe.report.disk_free_mb} МБ свободно</dd>
            </div>
            <div>
              <dt>ip_forward</dt>
              <dd>{probe.report.ip_forward}</dd>
            </div>
            <div>
              <dt>{t('nodes.firewall')}</dt>
              <dd>{probe.report.firewall || 'нет'}</dd>
            </div>
            <div>
              <dt>{t('nodes.time')}</dt>
              <dd>{probe.report.time_sync}</dd>
            </div>
            <div>
              <dt>{t('nodes.panel_reach')}</dt>
              <dd>
                {probe.report.panel_reachable
                  ? t('nodes.panel_reach.ok')
                  : t('nodes.panel_reach.fail')}
                {probe.report.panel_addr ? ` · ${probe.report.panel_addr}` : ''}
              </dd>
            </div>
          </dl>

          {blockers.length > 0 && (
            <div className="error">
              <strong>{t('nodes.blockers')}</strong>
              <ul>
                {blockers.map((b) => (
                  <li key={b}>{b}</li>
                ))}
              </ul>
            </div>
          )}

          <h3>{t('nodes.changes')}</h3>
          <ul className="plain">
            {(probe.changes ?? []).map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>

          {(probe.warnings ?? []).length > 0 && (
            <div className="warn">
              <strong>{t('nodes.warnings')}</strong>
              <ul>
                {(probe.warnings ?? []).map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          <button className="primary" disabled={!canInstall} onClick={() => void install()}>
            {t('nodes.install')}
          </button>
        </div>
      )}
    </div>
  );
}

function Services({ nodeId, onError }: { nodeId: number; onError: (s: string) => void }) {
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [revision, setRevision] = useState<RevisionItem | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ services: ServiceItem[]; revision: RevisionItem | null }>(
        `/api/nodes/${nodeId}/services`,
      );
      setServices(res.services ?? []);
      setRevision(res.revision ?? null);
    } catch (e) {
      onError(errorText(e));
    }
  }, [nodeId, onError]);

  useEffect(() => {
    void load();
  }, [load]);

  const apply = async () => {
    setBusy(true);
    try {
      await api.post(`/api/nodes/${nodeId}/apply`);
      await load();
    } catch (e) {
      onError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <div className="row between">
        <span className="muted small">
          {t('nodes.services')}: {services.length === 0 ? t('nodes.no_services') : ''}
          {revision ? ` · ${t('nodes.revision')} ${revision.number} (${revision.status})` : ''}
        </span>
        <button className="ghost small" disabled={busy} onClick={() => void apply()}>
          {t('nodes.apply')}
        </button>
      </div>
      {services.map((s) => (
        <div key={s.id} className="profile">
          <div className="row between">
            <span className="mono">
              {s.type} · {s.name} · {s.endpoint}
            </span>
            <span className={`badge ${s.state === 'running' ? 'ok' : s.state === 'failed' ? 'fail' : 'info'}`}>
              {t(`nodes.service_state.${s.state}` as 'nodes.service_state.running')}
            </span>
          </div>
          <p className="muted small">
            {s.subnet} · MTU {s.mtu ?? '—'} · {s.obfuscation} · {s.container}
          </p>
        </div>
      ))}
    </div>
  );
}
