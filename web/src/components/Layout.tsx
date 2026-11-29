import type { ReactNode } from 'react';
import { useState } from 'react';
import { t } from '../i18n';
import { applyTheme, currentTheme, type Theme } from '../theme';
import type { Me } from '../api';

export type Page = 'overview' | 'settings';

type NavItem = {
  id: Page | null;
  label: string;
  hint?: string;
};

const nav: NavItem[] = [
  { id: 'overview', label: t('nav.overview') },
  { id: 'settings', label: t('nav.settings') },
  { id: null, label: t('nav.nodes'), hint: t('nav.soon') },
  { id: null, label: t('nav.clients'), hint: t('nav.soon') },
  { id: null, label: t('nav.topology'), hint: t('nav.soon') },
  { id: null, label: t('nav.routing'), hint: t('nav.soon') },
  { id: null, label: t('nav.stats'), hint: t('nav.soon') },
  { id: null, label: t('nav.backups'), hint: t('nav.soon') },
];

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
            <span className="muted">{me.username}</span>
            <span className="dot" />
            <span className="muted">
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
        <main className="content">{children}</main>
      </div>
    </div>
  );
}
