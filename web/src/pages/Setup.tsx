import { useState } from 'react';
import { api, errorText, setCsrf } from '../api';
import { t } from '../i18n';
import CopyField from '../components/CopyField';

type Props = {
  onFinished: () => void;
};

type Step = 'credentials' | 'totp' | 'recovery';

export default function Setup({ onFinished }: Props) {
  const [step, setStep] = useState<Step>('credentials');
  const [token, setToken] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [secret, setSecret] = useState('');
  const [otpauth, setOtpauth] = useState('');
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const begin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (password !== repeat) {
      setError(t('setup.mismatch'));
      return;
    }
    setBusy(true);
    try {
      const res = await api.post<{ totp_secret: string; otpauth_url: string }>('/api/setup/begin', {
        token,
        username,
        password,
      });
      setSecret(res.totp_secret);
      setOtpauth(res.otpauth_url);
      setStep('totp');
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const complete = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await api.post<{ recovery_codes: string[] }>('/api/setup/complete', {
        token,
        code: code.trim(),
      });
      setCsrf('');
      setCodes(res.recovery_codes);
      setStep('recovery');
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="centered">
      <div className="card narrow">
        <h1>{t('setup.title')}</h1>
        <p className="muted">
          {t('setup.step', {
            n: step === 'credentials' ? 1 : step === 'totp' ? 2 : 3,
            total: 3,
          })}
        </p>

        {step === 'credentials' && (
          <form onSubmit={(e) => void begin(e)}>
            <p className="muted">{t('setup.intro')}</p>
            <label className="field">
              <span className="label">{t('setup.token')}</span>
              <input value={token} onChange={(e) => setToken(e.target.value)} required autoFocus />
            </label>
            <label className="field">
              <span className="label">{t('setup.username')}</span>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                required
              />
            </label>
            <label className="field">
              <span className="label">{t('setup.password')}</span>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="new-password"
                required
              />
              <span className="hint">{t('setup.password_hint')}</span>
            </label>
            <label className="field">
              <span className="label">{t('setup.password_repeat')}</span>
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
              {busy ? t('app.loading') : t('setup.next')}
            </button>
          </form>
        )}

        {step === 'totp' && (
          <form onSubmit={(e) => void complete(e)}>
            <p className="muted">{t('setup.totp_intro')}</p>
            <CopyField label={t('setup.totp_secret')} value={secret} />
            <CopyField label={t('setup.totp_link')} value={otpauth} mono={false} />
            <label className="field">
              <span className="label">{t('setup.totp_code')}</span>
              <input
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="000000"
                required
                autoFocus
              />
            </label>
            {error && <p className="error">{error}</p>}
            <button className="primary" type="submit" disabled={busy}>
              {busy ? t('app.loading') : t('setup.finish')}
            </button>
          </form>
        )}

        {step === 'recovery' && (
          <div>
            <h2>{t('setup.done_title')}</h2>
            <p className="muted">{t('setup.done_intro')}</p>
            <p className="warn">{t('setup.recovery_warning')}</p>
            <div className="codes">
              {codes.map((c) => (
                <code key={c} className="mono">
                  {c}
                </code>
              ))}
            </div>
            <button className="primary" onClick={onFinished}>
              {t('setup.to_login')}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
