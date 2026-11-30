import { useEffect, useState } from 'react';
import { api, errorText, type EventItem, type Me, type SystemInfo } from '../api';
import { t } from '../i18n';

type Props = {
  me: Me;
};

function modeLabel(mode: string): string {
  return mode === 'node' ? t('overview.mode.node') : t('overview.mode.separate');
}

export default function Overview({ me }: Props) {
  const [info, setInfo] = useState<SystemInfo | null>(null);
  const [events, setEvents] = useState<EventItem[]>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const [sys, ev] = await Promise.all([
          api.get<SystemInfo>('/api/system'),
          api.get<{ items: EventItem[] }>('/api/events?limit=10'),
        ]);
        if (!alive) return;
        setInfo(sys);
        setEvents(ev.items ?? []);
      } catch (e) {
        if (alive) setError(errorText(e));
      }
    };
    void load();
    const id = window.setInterval(() => void load(), 15000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  return (
    <div className="stack">
      <h1>{t('overview.title')}</h1>

      {info?.public_warning && !info.tls && <p className="warn">{t('overview.public_warning')}</p>}
      {error && <p className="error">{error}</p>}

      <section className="card">
        <h2>{t('overview.system')}</h2>
        <dl className="grid">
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
            <dd>{info?.tls ? 'да' : 'нет'}</dd>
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
      </section>

      <section className="card">
        <h2>{t('overview.security')}</h2>
        <dl className="grid">
          <div>
            <dt>{t('overview.recovery_left')}</dt>
            <dd>{me.recovery_codes_left}</dd>
          </div>
          <div>
            <dt>{t('overview.session_until')}</dt>
            <dd>{new Date(me.session_expires_at).toLocaleString()}</dd>
          </div>
        </dl>
      </section>

      <section className="card">
        <h2>{t('overview.events')}</h2>
        {events.length === 0 ? (
          <p className="muted">{t('overview.no_events')}</p>
        ) : (
          <ul className="events">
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

      <p className="muted">{t('overview.next_stage')}</p>
    </div>
  );
}
