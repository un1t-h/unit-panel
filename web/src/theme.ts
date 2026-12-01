export type Theme = 'auto' | 'light' | 'dark';

const key = 'vpnpanel.theme';
const darkDefaultKey = 'vpnpanel.theme.dark-default';

export function currentTheme(): Theme {
  const v = localStorage.getItem(key);
  // Один раз переводим старый auto на тёмную тему редизайна;
  // явный выбор light/dark пользователя не трогаем.
  if (!localStorage.getItem(darkDefaultKey)) {
    localStorage.setItem(darkDefaultKey, '1');
    if (!v || v === 'auto') {
      localStorage.setItem(key, 'dark');
      return 'dark';
    }
  }
  return v === 'light' || v === 'dark' ? v : 'dark';
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem(key, theme);
}

export function initTheme(): void {
  applyTheme(currentTheme());
}
