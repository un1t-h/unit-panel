import { useCallback, useEffect, useState } from 'react';
import { api, errorText, type RoutingState, type PlanResult } from '../api';
import { t } from '../i18n';

export default function RoutingPage() {
  const [state, setState] = useState<RoutingState>({ chains: [], lists: [], rules: [] });
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState('');
  const [plan, setPlan] = useState<PlanResult | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await api.get<RoutingState>('/api/routing');
      setState({ chains: res.chains ?? [], lists: res.lists ?? [], rules: res.rules ?? [] });
      setError('');
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 15000);
    return () => window.clearInterval(id);
  }, [load]);

  const refresh = async () => {
    setBusy(true);
    try {
      await api.post('/api/lists/refresh');
      window.setTimeout(() => void load(), 3000);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleList = async (key: string, enabled: boolean) => {
    try {
      await api.put(`/api/lists/${key}`, { enabled });
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const setMode = async (chainID: number, mode: string) => {
    try {
      await api.put(`/api/chains/${chainID}`, { mode });
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const probe = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.get<PlanResult>(`/api/routing/plan?query=${encodeURIComponent(query)}`);
      setPlan(res);
    } catch (err) {
      setError(errorText(err));
    }
  };

  const failOpenChain = state.chains.find((c) => c.on_failure === 'fail-open');

  return (
    <div className="stack">
      <h1>{t('routing.title')}</h1>
      {error && <p className="error">{error}</p>}

      <div className="card">
        <div className="row between">
          <h2>{t('routing.presets')}</h2>
          <button className="ghost small" disabled={busy} onClick={() => void refresh()}>
            {t('routing.refresh')}
          </button>
        </div>

        {state.chains.length > 0 && (
          <div className="row gap wrap">
            {state.chains.map((c) => (
              <label className="field inline-field" key={c.id}>
                <span className="label">
                  {c.name} · {t('topology.mode')}
                </span>
                <select value={c.mode} onChange={(e) => void setMode(c.id, e.target.value)}>
                  <option value="blocked-only">{t('topology.mode.blocked')}</option>
                  <option value="ru-direct">{t('topology.mode.ru')}</option>
                </select>
              </label>
            ))}
          </div>
        )}

        <div className="stack tight">
          {state.lists.map((l) => (
            <label className="checkbox" key={l.key}>
              <input
                type="checkbox"
                checked={l.enabled}
                onChange={(e) => void toggleList(l.key, e.target.checked)}
              />
              <span>
                {l.name}
                <span className="muted small">
                  {' · '}
                  {l.target === 'proxy' ? t('routing.via_chain') : t('routing.direct')}
                  {l.entries ? ` · ${l.entries}` : ''}
                  {l.updated_at
                    ? ` · ${new Date(l.updated_at).toLocaleDateString()}`
                    : ` · ${t('routing.never')}`}
                </span>
                {l.error ? <span className="badge fail small">{t('routing.list_error')}</span> : null}
              </span>
            </label>
          ))}
        </div>

        <p className="muted small">{t('routing.games_hint')}</p>
        <p className="muted small">{t('routing.presets_hint')}</p>
        {failOpenChain && <p className="warn small">{t('topology.fail_open_warn')}</p>}
      </div>

      <div className="card">
        <h2>{t('routing.probe')}</h2>
        <form className="row gap end" onSubmit={(e) => void probe(e)}>
          <label className="field inline-field grow">
            <span className="label">{t('routing.probe_hint')}</span>
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="example.com или 1.1.1.1"
            />
          </label>
          <button className="primary" type="submit" disabled={!query}>
            {t('routing.probe_run')}
          </button>
        </form>
        {plan && (
          <p className={plan.action === 'proxy' ? 'warn' : 'ok'}>
            <strong>{plan.query}</strong> →{' '}
            {plan.action === 'proxy' ? t('routing.via_chain') : t('routing.direct')}
            <span className="muted"> · {plan.reason}</span>
          </p>
        )}
      </div>

      <div className="card">
        <h2>{t('routing.rules')}</h2>
        {state.rules.length === 0 ? (
          <p className="muted">{t('routing.no_rules')}</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('routing.action')}</th>
                <th>{t('routing.kind')}</th>
                <th>{t('routing.value')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {state.rules.map((r) => (
                <tr key={r.id}>
                  <td>
                    <span className={`badge ${r.action === 'proxy' ? 'warning' : 'ok'}`}>
                      {r.action === 'proxy' ? t('routing.via_chain') : t('routing.direct')}
                    </span>
                  </td>
                  <td className="small">{r.kind}</td>
                  <td className="mono">{r.value}</td>
                  <td>
                    <button
                      className="ghost small"
                      onClick={async () => {
                        try {
                          await api.del(`/api/rules/${r.id}`);
                          await load();
                        } catch (e) {
                          setError(errorText(e));
                        }
                      }}
                    >
                      {t('topology.remove')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <AddRule onDone={load} onError={setError} />
      </div>

      <p className="muted small">{t('routing.lists_hint')}</p>
    </div>
  );
}

function AddRule({
  onDone,
  onError,
}: {
  onDone: () => Promise<void>;
  onError: (s: string) => void;
}) {
  const [action, setAction] = useState<'direct' | 'proxy'>('proxy');
  const [kind, setKind] = useState<'domain' | 'cidr'>('domain');
  const [value, setValue] = useState('');

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/rules', { action, kind, value, note: '' });
      setValue('');
      await onDone();
    } catch (err) {
      onError(errorText(err));
    }
  };

  return (
    <form className="row gap wrap end" onSubmit={(e) => void submit(e)}>
      <label className="field inline-field">
        <span className="label">{t('routing.action')}</span>
        <select value={action} onChange={(e) => setAction(e.target.value as 'direct' | 'proxy')}>
          <option value="proxy">{t('routing.via_chain')}</option>
          <option value="direct">{t('routing.direct')}</option>
        </select>
      </label>
      <label className="field inline-field">
        <span className="label">{t('routing.kind')}</span>
        <select value={kind} onChange={(e) => setKind(e.target.value as 'domain' | 'cidr')}>
          <option value="domain">domain</option>
          <option value="cidr">cidr</option>
        </select>
      </label>
      <label className="field inline-field grow">
        <span className="label">{t('routing.value')}</span>
        <input
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={kind === 'domain' ? 'example.com' : '203.0.113.0/24'}
        />
      </label>
      <button className="primary" type="submit" disabled={!value}>
        {t('routing.add_rule')}
      </button>
    </form>
  );
}
