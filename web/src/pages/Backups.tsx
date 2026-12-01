import { useCallback, useEffect, useState } from 'react';
import { api, errorText, getCsrf, type BackupItem, type BackupSchedule } from '../api';
import { t } from '../i18n';

export default function Backups() {
  const [list, setList] = useState<BackupItem[]>([]);
  const [schedule, setSchedule] = useState<BackupSchedule>({ enabled: false, interval_hours: 24, keep: 14 });
  const [password, setPassword] = useState('');
  const [password2, setPassword2] = useState('');
  const [schedulePassword, setSchedulePassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [importPassword, setImportPassword] = useState('');
  const [importFile, setImportFile] = useState<File | null>(null);
  const [transferURLs, setTransferURLs] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ backups: BackupItem[]; schedule: BackupSchedule }>('/api/backups');
      setList(res.backups ?? []);
      setSchedule(res.schedule ?? { enabled: false, interval_hours: 24, keep: 14 });
      setError('');
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 30000);
    return () => window.clearInterval(id);
  }, [load]);

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password !== password2) {
      setError(t('backups.mismatch'));
      return;
    }
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api.post('/api/backups', { password });
      setPassword('');
      setPassword2('');
      setNotice(t('backups.created'));
      await load();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const saveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api.put('/api/backups/schedule', { ...schedule, password: schedulePassword });
      setSchedulePassword('');
      setNotice(t('backups.schedule_saved'));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const doImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!importFile || !importPassword) return;
    if (!window.confirm(t('backups.import_confirm'))) return;
    setBusy(true);
    setError('');
    try {
      const form = new FormData();
      form.append('file', importFile);
      form.append('password', importPassword);
      const res = await fetch('/api/backups/import', {
        method: 'POST',
        body: form,
        credentials: 'same-origin',
        headers: { 'X-CSRF-Token': getCsrf() },
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({ message: 'ошибка импорта' }));
        throw new Error(body.message ?? 'ошибка импорта');
      }
      setNotice(t('backups.importing'));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const transfer = async (e: React.FormEvent) => {
    e.preventDefault();
    const urls = transferURLs
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    setBusy(true);
    setError('');
    try {
      const res = await api.post<{ updated: number; failed: number }>('/api/transfer', { urls });
      setNotice(t('backups.transfer_done', { n: res.updated }));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="stack">
      <h1>{t('backups.title')}</h1>
      {error && <p className="error">{error}</p>}
      {notice && <p className="ok">{notice}</p>}

      <form className="card" onSubmit={(e) => void create(e)}>
        <h2>{t('backups.create')}</h2>
        <p className="muted small">{t('backups.create_hint')}</p>
        <div className="grid two">
          <label className="field">
            <span className="label">{t('backups.password')}</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          </label>
          <label className="field">
            <span className="label">{t('backups.password2')}</span>
            <input type="password" value={password2} onChange={(e) => setPassword2(e.target.value)} required />
          </label>
        </div>
        <button className="primary" type="submit" disabled={busy || password.length < 8}>
          {busy ? t('app.loading') : t('backups.create_button')}
        </button>
      </form>

      <div className="card">
        <h2>{t('backups.list')}</h2>
        {list.length === 0 ? (
          <p className="muted">{t('backups.empty')}</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('backups.name')}</th>
                <th>{t('backups.size')}</th>
                <th>{t('backups.date')}</th>
                <th>SHA-256</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.map((b) => (
                <tr key={b.name}>
                  <td className="mono small">{b.name}</td>
                  <td>{fmtBytes(b.size)}</td>
                  <td className="small">{new Date(b.created_at).toLocaleString()}</td>
                  <td className="mono small">{b.sha256.slice(0, 12)}…</td>
                  <td>
                    <a className="btn small" href={`/api/backups/${encodeURIComponent(b.name)}`}>
                      {t('backups.download')}
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <form className="card" onSubmit={(e) => void saveSchedule(e)}>
        <h2>{t('backups.schedule')}</h2>
        <label className="checkbox">
          <input
            type="checkbox"
            checked={schedule.enabled}
            onChange={(e) => setSchedule({ ...schedule, enabled: e.target.checked })}
          />
          <span>{t('backups.schedule_enable')}</span>
        </label>
        <div className="grid two">
          <label className="field">
            <span className="label">{t('backups.interval')}</span>
            <input
              type="number"
              min={1}
              value={schedule.interval_hours}
              onChange={(e) => setSchedule({ ...schedule, interval_hours: Number(e.target.value) })}
            />
          </label>
          <label className="field">
            <span className="label">{t('backups.keep')}</span>
            <input
              type="number"
              min={1}
              value={schedule.keep}
              onChange={(e) => setSchedule({ ...schedule, keep: Number(e.target.value) })}
            />
          </label>
        </div>
        <label className="field">
          <span className="label">{t('backups.archive_password')}</span>
          <input
            type="password"
            value={schedulePassword}
            onChange={(e) => setSchedulePassword(e.target.value)}
            autoComplete="new-password"
          />
          <span className="hint">{t('backups.archive_password_hint')}</span>
        </label>
        <button className="primary" type="submit" disabled={busy}>
          {t('app.save')}
        </button>
      </form>

      <form className="card" onSubmit={(e) => void doImport(e)}>
        <h2>{t('backups.import')}</h2>
        <p className="warn small">{t('backups.import_hint')}</p>
        <div className="grid two">
          <label className="field">
            <span className="label">{t('backups.file')}</span>
            <input type="file" accept=".vpb" onChange={(e) => setImportFile(e.target.files?.[0] ?? null)} />
          </label>
          <label className="field">
            <span className="label">{t('backups.password')}</span>
            <input
              type="password"
              value={importPassword}
              onChange={(e) => setImportPassword(e.target.value)}
            />
          </label>
        </div>
        <button className="danger" type="submit" disabled={busy || !importFile || !importPassword}>
          {t('backups.import_button')}
        </button>
      </form>

      <form className="card" onSubmit={(e) => void transfer(e)}>
        <h2>{t('backups.transfer')}</h2>
        <p className="muted small">{t('backups.transfer_hint')}</p>
        <label className="field">
          <span className="label">{t('backups.transfer_urls')}</span>
          <textarea
            rows={3}
            value={transferURLs}
            onChange={(e) => setTransferURLs(e.target.value)}
            placeholder={'https://203.0.113.5:8444'}
          />
        </label>
        <button className="primary" type="submit" disabled={busy || transferURLs.trim() === ''}>
          {t('backups.transfer_button')}
        </button>
      </form>
    </div>
  );
}

function fmtBytes(v: number): string {
  if (!v) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ'];
  let i = 0;
  let n = v;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}
