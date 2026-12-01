import { useCallback, useEffect, useState } from 'react';
import { api, errorText, setCsrf, setUnauthorizedHandler, type Me, type SetupStatus } from './api';
import { t } from './i18n';
import Login from './pages/Login';
import Setup from './pages/Setup';
import Overview from './pages/Overview';
import Nodes from './pages/Nodes';
import Clients from './pages/Clients';
import TopologyPage from './pages/Topology';
import RoutingPage from './pages/Routing';
import Statistics from './pages/Statistics';
import Backups from './pages/Backups';
import Settings from './pages/Settings';
import Layout, { type Page } from './components/Layout';

type Phase = 'loading' | 'setup' | 'login' | 'ready' | 'error';

const PAGES: Page[] = ['overview', 'nodes', 'clients', 'topology', 'routing', 'stats', 'backups', 'settings'];

// Вкладка живёт в адресе (#/nodes): перезагрузка страницы возвращает туда же.
function pageFromHash(): Page {
  const value = window.location.hash.replace(/^#\/?/, '');
  return PAGES.includes(value as Page) ? (value as Page) : 'overview';
}

export default function App() {
  const [phase, setPhase] = useState<Phase>('loading');
  const [me, setMe] = useState<Me | null>(null);
  const [page, setPage] = useState<Page>(pageFromHash);
  const [error, setError] = useState('');

  const bootstrap = useCallback(async () => {
    setError('');
    try {
      const status = await api.get<SetupStatus>('/api/setup/status');
      if (status.needs_setup) {
        setPhase('setup');
        return;
      }
      const profile = await api.get<Me>('/api/me');
      setCsrf(profile.csrf);
      setMe(profile);
      setPhase('ready');
    } catch (e) {
      if (typeof e === 'object' && e !== null && 'status' in e && e.status === 401) {
        setPhase('login');
        return;
      }
      setError(errorText(e));
      setPhase('error');
    }
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  // Любой 401 после истечения сессии возвращает на форму входа, а не
  // оставляет страницу в бесконечных ошибках «требуется вход».
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setMe(null);
      setCsrf('');
      setPhase('login');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const target = `#/${page}`;
    if (window.location.hash !== target) {
      window.history.replaceState(null, '', target);
    }
  }, [page]);

  const onLoggedIn = useCallback(async () => {
    await bootstrap();
  }, [bootstrap]);

  const logout = useCallback(async () => {
    try {
      await api.post('/api/logout');
    } catch {
      /* сессия могла уже истечь */
    }
    setMe(null);
    setCsrf('');
    setPhase('login');
  }, []);

  if (phase === 'loading') {
    return <div className="centered muted">{t('app.loading')}</div>;
  }

  if (phase === 'error') {
    return (
      <div className="centered">
        <div className="card narrow">
          <h1>{t('app.network_error')}</h1>
          <p className="muted">{error}</p>
          <button className="primary" onClick={() => void bootstrap()}>
            {t('app.retry')}
          </button>
        </div>
      </div>
    );
  }

  if (phase === 'setup') {
    return <Setup onFinished={() => void bootstrap()} />;
  }

  if (phase === 'login' || !me) {
    return <Login onSuccess={onLoggedIn} />;
  }

  return (
    <Layout page={page} onNavigate={setPage} me={me} onLogout={logout}>
      {page === 'overview' && <Overview me={me} />}
      {page === 'nodes' && <Nodes onChanged={() => undefined} />}
      {page === 'clients' && <Clients />}
      {page === 'topology' && <TopologyPage />}
      {page === 'routing' && <RoutingPage />}
      {page === 'stats' && <Statistics />}
      {page === 'backups' && <Backups />}
      {page === 'settings' && <Settings me={me} onMeChanged={setMe} />}
    </Layout>
  );
}
