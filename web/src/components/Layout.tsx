import type { ReactNode } from 'react';
import { useState } from 'react';
import { t } from '../i18n';
import { applyTheme, currentTheme, type Theme } from '../theme';
import type { Me } from '../api';

export type Page = 'overview' | 'nodes' | 'clients' | 'topology' | 'routing' | 'stats' | 'backups' | 'settings';

type NavItem = {
  id: Page | null;
  label: string;
  hint?: string;
};

const nav: NavItem[] = [
  { id: 'overview', label: t('nav.overview') },
  { id: 'nodes', label: t('nav.nodes') },
  { id: 'clients', label: t('nav.clients') },
  { id: 'topology', label: t('nav.topology') },
  { id: 'routing', label: t('nav.routing') },
  { id: 'stats', label: t('nav.stats') },
  { id: 'backups', label: t('nav.backups') },
  { id: 'settings', label: t('nav.settings') },
];

const pageTitles: Record<Page, string> = {
  overview: t('nav.overview'),
  nodes: t('nav.nodes'),
  clients: t('nav.clients'),
  topology: t('nav.topology'),
  routing: t('nav.routing'),
  stats: t('nav.stats'),
  backups: t('nav.backups'),
  settings: t('nav.settings'),
};

type Props = {
  page: Page;
  onNavigate: (page: Page) => void;
  me: Me;
  onLogout: () => void;
  children: ReactNode;
};

export default function Layout({ page, onNavigate, me, onLogout, children }: Props) {
  const [theme, setTheme] = useState<Theme>(currentTheme());

  const changeTheme = (value: Theme) => {
    setTheme(value);
    applyTheme(value);
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">VPN</span>
          <span className="brand-name">{t('app.name')}</span>
        </div>
        <div className="nav-label">{t('nav.group')}</div>
        <nav>
          {nav.map((item) =>
            item.id ? (
              <button
                key={item.label}
                className={item.id === page ? 'nav-item active' : 'nav-item'}
                onClick={() => onNavigate(item.id as Page)}
              >
                {item.label}
              </button>
            ) : (
              <span key={item.label} className="nav-item disabled" title={item.hint}>
                {item.label}
                <span className="nav-hint">{item.hint}</span>
              </span>
            ),
          )}
        </nav>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="topbar-left">
            <strong className="page-title">{pageTitles[page]}</strong>
            <span className="dot" />
            <span className="muted topbar-user">{me.username}</span>
            <span className="muted topbar-recovery">
              {t('overview.recovery_left')}: {me.recovery_codes_left}
            </span>
          </div>
          <div className="topbar-right">
            <label className="theme-select">
              <span className="muted">{t('app.theme')}</span>
              <select value={theme} onChange={(e) => changeTheme(e.target.value as Theme)}>
                <option value="auto">{t('app.theme.auto')}</option>
                <option value="light">{t('app.theme.light')}</option>
                <option value="dark">{t('app.theme.dark')}</option>
              </select>
            </label>
            <button className="ghost" onClick={onLogout}>
              {t('app.logout')}
            </button>
          </div>
        </header>
        <main className="content">
          <div className="page-enter" key={page}>
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
