import { useEffect, useState } from 'react';
import {
  api,
  errorText,
  type AccessInfo,
  type AuditItem,
  type Me,
  type SessionItem,
} from '../api';
import { t, type MessageKey } from '../i18n';
import CopyField from '../components/CopyField';

type Tab = 'access' | 'security' | 'sessions' | 'audit';

const tabs: { id: Tab; label: MessageKey }[] = [
  { id: 'access', label: 'settings.tab.access' },
  { id: 'security', label: 'settings.tab.security' },
  { id: 'sessions', label: 'settings.tab.sessions' },
  { id: 'audit', label: 'settings.tab.audit' },
];

type Props = {
  me: Me;
  onMeChanged: (me: Me) => void;
};

export default function Settings({ me, onMeChanged }: Props) {
  const [tab, setTab] = useState<Tab>('access');
  const [notice, setNotice] = useState('');

  return (
    <div className="stack">
      <h1>{t('settings.title')}</h1>

      <div className="tabs">
        {tabs.map((item) => (
          <button
            key={item.id}
            className={tab === item.id ? 'tab active' : 'tab'}
            onClick={() => {
              setTab(item.id);
              setNotice('');
            }}
          >
            {t(item.label)}
          </button>
        ))}
      </div>

      {notice && <p className="ok">{notice}</p>}

      {tab === 'access' && <AccessTab onNotice={setNotice} />}
      {tab === 'security' && (
        <SecurityTab me={me} onMeChanged={onMeChanged} onNotice={setNotice} />
      )}
      {tab === 'sessions' && <SessionsTab onNotice={setNotice} />}
      {tab === 'audit' && <AuditTab />}
    </div>
  );
}

function AccessTab({ onNotice }: { onNotice: (s: string) => void }) {
  const [info, setInfo] = useState<AccessInfo | null>(null);
  const [listen, setListen] = useState('');
  const [tls, setTls] = useState(false);
  const [confirmPublic, setConfirmPublic] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    void (async () => {
      try {
        const res = await api.get<AccessInfo>('/api/access');
        setInfo(res);
        setListen(res.listen);
        setTls(res.tls);
      } catch (e) {
        setError(errorText(e));
      }
    })();
  }, []);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.put('/api/access', {
        listen,
        tls: tls ? 'auto' : 'off',
        confirm_public: confirmPublic,
      });
      onNotice(t('settings.access.saved'));
    } catch (err) {
      setError(errorText(err));
    }
  };

  if (info && !info.rebind_allowed) {
    return (
      <div className="card">
        <h2>{t('settings.access.title')}</h2>
        <dl className="grid compact">
          <div>
            <dt>{t('settings.access.listen')}</dt>
            <dd className="mono">{info.listen}</dd>
          </div>
          <div>
            <dt>{t('settings.access.tls')}</dt>
            <dd>{info.tls ? 'да' : 'нет'}</dd>
          </div>
        </dl>
        <p className="muted small">{t('settings.access.published_hint')}</p>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={(e) => void save(e)}>
      <h2>{t('settings.access.title')}</h2>

      <label className="field">
        <span className="label">{t('settings.access.listen')}</span>
        <input value={listen} onChange={(e) => setListen(e.target.value)} className="mono" />
      </label>

      <label className="checkbox">
        <input type="checkbox" checked={tls} onChange={(e) => setTls(e.target.checked)} />
        <span>{t('settings.access.tls')}</span>
      </label>

      <label className="checkbox">
        <input
          type="checkbox"
          checked={confirmPublic}
          onChange={(e) => setConfirmPublic(e.target.checked)}
        />
        <span>{t('settings.access.public_confirm')}</span>
      </label>

      {info && <p className="muted small">{t('settings.access.ssh_hint')}: <code>{info.ssh_hint}</code></p>}

      {error && <p className="error">{error}</p>}

      <button className="primary" type="submit">
        {t('app.save')}
      </button>
    </form>
  );
}

function SecurityTab({
  me,
  onMeChanged,
  onNotice,
}: {
  me: Me;
  onMeChanged: (me: Me) => void;
  onNotice: (s: string) => void;
}) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const change = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (next !== repeat) {
      setError(t('setup.mismatch'));
      return;
    }
    setBusy(true);
    try {
      await api.post('/api/me/password', { current_password: current, new_password: next });
      setCurrent('');
      setNext('');
      setRepeat('');
      onNotice(t('settings.password.changed'));
      const fresh = await api.get<Me>('/api/me');
      onMeChanged(fresh);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <form className="card" onSubmit={(e) => void change(e)}>
        <h2>{t('settings.password.title')}</h2>
        <label className="field">
          <span className="label">{t('settings.password.current')}</span>
          <input
            type="password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
            autoComplete="current-password"
            required
          />
        </label>
        <label className="field">
          <span className="label">{t('settings.password.new')}</span>
          <input
            type="password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
            autoComplete="new-password"
            required
          />
        </label>
        <label className="field">
          <span className="label">{t('settings.password.repeat')}</span>
          <input
            type="password"
            value={repeat}
            onChange={(e) => setRepeat(e.target.value)}
            autoComplete="new-password"
            required
          />
        </label>
        {error && <p className="error">{error}</p>}
        <button className="primary" type="submit" disabled={busy}>
          {busy ? t('app.loading') : t('app.save')}
        </button>
      </form>

      <TotpCard me={me} onMeChanged={onMeChanged} onNotice={onNotice} />
    </div>
  );
}

function TotpCard({
  me,
  onMeChanged,
  onNotice,
}: {
  me: Me;
  onMeChanged: (me: Me) => void;
  onNotice: (s: string) => void;
}) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [secret, setSecret] = useState('');
  const [otpauth, setOtpauth] = useState('');
  const [codes, setCodes] = useState<string[]>([]);
  const [error, setError] = useState('');

  const rotate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const res = await api.post<{
        totp_secret: string;
        otpauth_url: string;
        recovery_codes: string[];
      }>('/api/me/totp/rotate', { password, code: code.trim() });
      setSecret(res.totp_secret);
      setOtpauth(res.otpauth_url);
      setCodes(res.recovery_codes);
      setPassword('');
      setCode('');
      onNotice(t('settings.totp.rotate'));
      const fresh = await api.get<Me>('/api/me');
      onMeChanged(fresh);
    } catch (err) {
      setError(errorText(err));
    }
  };

  if (codes.length > 0) {
    return (
      <div className="card">
        <h2>{t('settings.totp.title')}</h2>
        <p className="warn">{t('settings.totp.new_codes')}</p>
        <CopyField label={t('settings.totp.new_secret')} value={secret} />
        <CopyField label={t('setup.totp_link')} value={otpauth} mono={false} />
        <div className="codes">
          {codes.map((c) => (
            <code key={c} className="mono">
              {c}
            </code>
          ))}
        </div>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={(e) => void rotate(e)}>
      <h2>{t('settings.totp.title')}</h2>
      <p className="muted">
        {t('settings.totp.enabled')} · {t('overview.recovery_left')}: {me.recovery_codes_left}
      </p>
      <p className="muted small">{t('settings.totp.rotate_hint')}</p>
      <label className="field">
        <span className="label">{t('login.password')}</span>
        <input
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password"
          required
        />
      </label>
      <label className="field">
        <span className="label">{t('login.code')}</span>
        <input
          value={code}
          onChange={(e) => setCode(e.target.value)}
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder="000000"
          required
        />
      </label>
      {error && <p className="error">{error}</p>}
      <button className="primary" type="submit">
        {t('settings.totp.rotate')}
      </button>
    </form>
  );
}

function SessionsTab({ onNotice }: { onNotice: (s: string) => void }) {
  const [items, setItems] = useState<SessionItem[]>([]);
  const [error, setError] = useState('');

  const load = async () => {
    try {
      const res = await api.get<{ sessions: SessionItem[] }>('/api/me/sessions');
      setItems(res.sessions ?? []);
    } catch (e) {
      setError(errorText(e));
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const revoke = async (id: string) => {
    try {
      await api.del(`/api/me/sessions/${id}`);
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const revokeOthers = async () => {
    try {
      await api.post('/api/me/sessions/revoke-others');
      onNotice(t('settings.sessions.revoked'));
      await load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="card">
      <h2>{t('settings.sessions.title')}</h2>
      {error && <p className="error">{error}</p>}
      <table className="table">
        <thead>
          <tr>
            <th>IP</th>
            <th>User-Agent</th>
            <th>{t('settings.audit.when')}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.id}>
              <td className="mono">{s.ip}</td>
              <td className="small">{s.user_agent}</td>
              <td className="small">{new Date(s.last_seen_at).toLocaleString()}</td>
              <td>
                {s.current ? (
                  <span className="badge info">{t('settings.sessions.current')}</span>
                ) : (
                  <button className="ghost small" onClick={() => void revoke(s.id)}>
                    {t('settings.sessions.revoke')}
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <button className="ghost" onClick={() => void revokeOthers()}>
        {t('settings.sessions.revoke_others')}
      </button>
    </div>
  );
}

function AuditTab() {
  const [items, setItems] = useState<AuditItem[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = async (offset: number) => {
    setBusy(true);
    try {
      const res = await api.get<{ items: AuditItem[]; total: number }>(
        `/api/audit?limit=50&offset=${offset}`,
      );
      setTotal(res.total);
      setItems((prev) => (offset === 0 ? (res.items ?? []) : [...prev, ...(res.items ?? [])]));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    void load(0);
  }, []);

  return (
    <div className="card">
      <h2>{t('settings.audit.title')}</h2>
      {error && <p className="error">{error}</p>}
      {items.length === 0 ? (
        <p className="muted">{t('settings.audit.empty')}</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>{t('settings.audit.when')}</th>
              <th>{t('settings.audit.action')}</th>
              <th>{t('settings.audit.target')}</th>
              <th>{t('settings.audit.result')}</th>
              <th>{t('settings.audit.ip')}</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td className="small">{new Date(a.at).toLocaleString()}</td>
                <td className="mono small">{a.action}</td>
                <td className="small">{a.target}</td>
                <td>
                  <span className={a.result === 'ok' ? 'badge ok' : 'badge fail'}>
                    {a.result === 'ok' ? t('result.ok') : t('result.fail')}
                  </span>
                </td>
                <td className="mono small">{a.ip}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {items.length < total && (
        <button className="ghost" disabled={busy} onClick={() => void load(items.length)}>
          {t('settings.audit.more')}
        </button>
      )}
    </div>
  );
}
