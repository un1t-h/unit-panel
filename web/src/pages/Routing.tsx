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

  const probe = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await api.get<PlanResult>(`/api/routing/plan?query=${encodeURIComponent(query)}`);
      setPlan(res);
    } catch (err) {
      setError(errorText(err));
    }
  };

  return (
    <div className="stack">
      <h1>{t('routing.title')}</h1>
      {error && <p className="error">{error}</p>}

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
            <strong>{plan.query}</strong> → {plan.action === 'proxy' ? t('routing.via_chain') : t('routing.direct')}
            <span className="muted"> · {plan.reason}</span>
          </p>
        )}
      </div>

      <div className="card">
        <div className="row between">
          <h2>{t('routing.lists')}</h2>
          <button className="ghost small" disabled={busy} onClick={() => void refresh()}>
            {t('routing.refresh')}
          </button>
        </div>
        <table className="table">
          <thead>
            <tr>
              <th>{t('routing.list_name')}</th>
              <th>{t('routing.list_target')}</th>
              <th>{t('routing.list_entries')}</th>
              <th>{t('routing.list_updated')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {state.lists.map((l) => (
              <tr key={l.key}>
                <td>
                  <div>{l.name}</div>
                  <div className="muted small mono">{l.url}</div>
                </td>
                <td>
                  <span className={`badge ${l.target === 'proxy' ? 'warning' : 'ok'}`}>
                    {l.target === 'proxy' ? t('routing.via_chain') : t('routing.direct')}
                  </span>
                </td>
                <td>{l.entries || '—'}</td>
                <td className="small">
                  {l.updated_at ? new Date(l.updated_at).toLocaleString() : t('routing.never')}
                </td>
                <td>
                  {l.error ? <span className="badge fail">{t('routing.list_error')}</span> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {state.lists.some((l) => l.error) && (
          <div className="error">
            {state.lists
              .filter((l) => l.error)
              .map((l) => (
                <div key={l.key}>
                  {l.key}: {l.error}
                </div>
              ))}
          </div>
        )}
        <p className="muted small">{t('routing.lists_hint')}</p>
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

      <div className="card">
        <h2>{t('routing.modes')}</h2>
        {state.chains.length === 0 ? (
          <p className="muted">{t('routing.no_chains')}</p>
        ) : (
          state.chains.map((c) => (
            <p key={c.id} className="small">
              <strong>{c.name}</strong>: {c.mode === 'ru-direct' ? t('topology.mode.ru') : t('topology.mode.blocked')}
              {' · '}
              {c.on_failure === 'fail-open' ? t('topology.fail_open') : t('topology.fail_closed')}
              {' · '}
              <span className="muted">{t('routing.modes_hint')}</span>
            </p>
          ))
        )}
      </div>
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
