import { useState } from 'react';
import { api, errorText, setCsrf } from '../api';
import { t } from '../i18n';

type Props = {
  onSuccess: () => Promise<void> | void;
};

export default function Login({ onSuccess }: Props) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await api.post<{ csrf: string }>('/api/login', {
        username,
        password,
        code: useRecovery ? '' : code.trim(),
        recovery_code: useRecovery ? recovery.trim() : '',
      });
      setCsrf(res.csrf);
      await onSuccess();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="centered">
      <form className="card narrow" onSubmit={(e) => void submit(e)}>
        <h1>{t('login.title')}</h1>

        <label className="field">
          <span className="label">{t('login.username')}</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            required
            autoFocus
          />
        </label>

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

        {useRecovery ? (
          <label className="field">
            <span className="label">{t('login.recovery')}</span>
            <input
              value={recovery}
              onChange={(e) => setRecovery(e.target.value)}
              autoComplete="one-time-code"
              placeholder="xxxx-xxxx-xxxx"
              required
            />
          </label>
        ) : (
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
        )}

        {error && <p className="error">{error}</p>}

        <button className="primary" type="submit" disabled={busy}>
          {busy ? t('app.loading') : t('login.submit')}
        </button>

        <button
          type="button"
          className="link"
          onClick={() => {
            setUseRecovery(!useRecovery);
            setError('');
          }}
        >
          {useRecovery ? t('login.use_totp') : t('login.use_recovery')}
        </button>
      </form>
    </div>
  );
}
