// Все пользовательские тексты — здесь. Структура допускает добавление языков:
// достаточно создать рядом en.ts с тем же набором ключей.
const ru = {
  'app.name': 'VPN Panel',
  'app.loading': 'Загрузка…',
  'app.retry': 'Повторить',
  'app.cancel': 'Отмена',
  'app.save': 'Сохранить',
  'app.close': 'Закрыть',
  'app.copy': 'Копировать',
  'app.copied': 'Скопировано',
  'app.theme': 'Тема',
  'app.theme.auto': 'Как в системе',
  'app.theme.light': 'Светлая',
  'app.theme.dark': 'Тёмная',
  'app.logout': 'Выйти',
  'app.network_error': 'Нет связи с панелью',

  'setup.title': 'Первичная настройка',
  'setup.intro':
    'Панель ещё не настроена. Код первичной настройки напечатал установщик — он же лежит в файле /data/setup-token на сервере.',
  'setup.step': 'Шаг {n} из {total}',
  'setup.token': 'Код настройки',
  'setup.username': 'Имя администратора',
  'setup.password': 'Пароль',
  'setup.password_hint': 'Не короче 12 символов, строчные и заглавные буквы, цифра',
  'setup.password_repeat': 'Пароль ещё раз',
  'setup.next': 'Продолжить',
  'setup.mismatch': 'Пароли не совпадают',
  'setup.totp_title': 'Второй фактор',
  'setup.totp_intro':
    'Добавьте секрет в приложение-аутентификатор (Aegis, Google Authenticator, 1Password) и введите код из него.',
  'setup.totp_secret': 'Секрет (base32)',
  'setup.totp_link': 'Ссылка otpauth',
  'setup.totp_code': 'Код из приложения',
  'setup.finish': 'Завершить настройку',
  'setup.done_title': 'Панель настроена',
  'setup.done_intro':
    'Сохраните коды восстановления: каждый работает один раз и больше не показывается.',
  'setup.recovery_title': 'Коды восстановления',
  'setup.recovery_warning': 'Распечатайте или сохраните в менеджере паролей. Без них вход восстановить нельзя.',
  'setup.to_login': 'Перейти в панель',

  'login.title': 'Вход',
  'login.username': 'Логин',
  'login.password': 'Пароль',
  'login.code': 'Код из приложения',
  'login.recovery': 'Код восстановления',
  'login.use_recovery': 'Использовать код восстановления',
  'login.use_totp': 'Вернуться к коду из приложения',
  'login.submit': 'Войти',
  'login.failed': 'Неверный логин, пароль или код',

  'nav.overview': 'Обзор',
  'nav.settings': 'Настройки',
  'nav.nodes': 'Узлы',
  'nav.clients': 'Клиенты',
  'nav.topology': 'Топология',
  'nav.routing': 'Маршрутизация',
  'nav.stats': 'Статистика',
  'nav.backups': 'Резервные копии',
  'nav.soon': 'скоро',

  'overview.title': 'Обзор',
  'overview.system': 'Панель',
  'overview.version': 'Версия',
  'overview.mode': 'Режим',
  'overview.mode.separate': 'отдельный сервер',
  'overview.mode.node': 'на узле',
  'overview.listen': 'Адрес',
  'overview.tls': 'HTTPS',
  'overview.schema': 'Схема базы',
  'overview.uptime': 'Работает с',
  'overview.events': 'Последние события',
  'overview.no_events': 'Событий пока нет',
  'overview.next_stage': 'Узлы, клиенты и цепочки появятся на следующих этапах.',
  'overview.public_warning':
    'Панель слушает публичный адрес без HTTPS. Это опасно: закройте доступ или включите HTTPS в настройках.',
  'overview.security': 'Безопасность',
  'overview.recovery_left': 'Осталось кодов восстановления',
  'overview.session_until': 'Сессия действует до',

  'settings.title': 'Настройки',
  'settings.tab.access': 'Доступ',
  'settings.tab.security': 'Безопасность',
  'settings.tab.sessions': 'Сессии',
  'settings.tab.audit': 'Журнал аудита',
  'settings.access.title': 'Способы доступа к панели',
  'settings.access.listen': 'Адрес прослушивания',
  'settings.access.tls': 'HTTPS (самоподписанный сертификат)',
  'settings.access.public_confirm':
    'Адрес публичный. Панель станет доступна из интернета — включайте только вместе с HTTPS.',
  'settings.access.ssh_hint': 'Доступ через SSH-туннель',
  'settings.access.saved': 'Сохранено. Если адрес изменился, переподключитесь по новому адресу.',
  'settings.access.warning_public': 'Публичный адрес без HTTPS запрещён',
  'settings.password.title': 'Смена пароля',
  'settings.password.current': 'Текущий пароль',
  'settings.password.new': 'Новый пароль',
  'settings.password.repeat': 'Новый пароль ещё раз',
  'settings.password.changed': 'Пароль изменён, остальные сессии закрыты',
  'settings.totp.title': 'Второй фактор',
  'settings.totp.enabled': 'TOTP включён',
  'settings.totp.rotate': 'Перевыпустить секрет',
  'settings.totp.rotate_hint': 'Понадобится текущий пароль и код. Старые коды восстановления перестанут работать.',
  'settings.totp.new_secret': 'Новый секрет',
  'settings.totp.new_codes': 'Новые коды восстановления',
  'settings.sessions.title': 'Активные сессии',
  'settings.sessions.current': 'текущая',
  'settings.sessions.revoke': 'Завершить',
  'settings.sessions.revoke_others': 'Завершить все другие',
  'settings.sessions.revoked': 'Сессии завершены',
  'settings.audit.title': 'Журнал аудита',
  'settings.audit.action': 'Действие',
  'settings.audit.target': 'Объект',
  'settings.audit.result': 'Результат',
  'settings.audit.ip': 'IP',
  'settings.audit.when': 'Когда',
  'settings.audit.empty': 'Записей нет',
  'settings.audit.more': 'Показать ещё',

  'result.ok': 'успех',
  'result.fail': 'отказ',
} as const;

export type MessageKey = keyof typeof ru;

export function t(key: MessageKey, vars?: Record<string, string | number>): string {
  let text: string = ru[key];
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      text = text.replaceAll(`{${k}}`, String(v));
    }
  }
  return text;
}
