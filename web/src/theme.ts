export type Theme = 'auto' | 'light' | 'dark';

const key = 'vpnpanel.theme';

export function currentTheme(): Theme {
  const v = localStorage.getItem(key);
  return v === 'light' || v === 'dark' ? v : 'dark';
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem(key, theme);
}

export function initTheme(): void {
  applyTheme(currentTheme());
}
