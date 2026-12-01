# unit-panel: план развития

Статус: рабочий документ. Ветка: `work/routing-v2`.
База: `f6db760` (01.12.2026).

## 1. Цели

1. **Надёжный split tunneling на входной ноде.** Сайты из direct-списков (RU, игры, ручные правила) должны ходить напрямую и видеть российский IP; proxy-сайты — только через выбранный выход. Direct-решение должно работать одинаково для клиентов и для return-трафика.
2. **Балансировка между выходными нодами.** Если у входа несколько выходов (основной + резервные), клиенты распределяются по ним с учётом реальной пропускной способности, задержки и загрузки. Есть ручной режим, автоматический и failover.
3. **Новый GUI.** Отзывчивый, масштабируемый, с real-time статистикой, графиками, анимациями и визуальным графом «клиенты → вход → выходы → интернет».
4. **Надёжность и безопасность.** Убрать утечки секретов, починить статистику, backup, цепочки, DoS-векторы и деградацию при росте.

## 2. Правила работы с продом

- Любое изменение на сервере — только после бэкапа: бинарник агента, `applied.json`, nft-ruleset, `ip rule`, состояние агента, compose/Dockerfile.
- Никаких изменений SSH, файрвола, маршрутов хоста и панели без отдельного подтверждения.
- Тестирование — сначала `entry-node` (вход), затем `exit-node-1`/`exit-node-2` (выходы). После каждого шага — проверка: SSH, панель `:8443`, агент `:8444`, VPN-клиенты, `curl` direct/proxy.
- Откат — одной командой/скриптом; старый контейнер/образ сохраняется.
- Не трогать чужие nft-таблицы (`f2b-table`, `ip nat/filter`), только `inet vpnpanel` и правила с нашими pref.
- Секреты не печатать в логи/вывод; конфиги только с redaction.

## 3. Фазы

### Phase 0. Базовая линия и страховка (0.5 дня)

- Снять и сохранить на каждом узле: `docker ps`, `docker inspect`, `ip rule`, `ip route`, `nft list table inet vpnpanel`, `applied.json`, `agent/state`, версии.
- Собрать тестовую матрицу: direct RU (2ip.ru), direct game, proxy (ifconfig.me), DNS, panel, SSH, agent, client handshake.
- Подготовить скрипты `scripts/backup-node-state.sh` и `scripts/rollback-node.sh` (в репозитории).
- Зафиксировать текущие IP/роли: entry-node — вход/панель, exit-node-1/NL — выходы.

**Приёмка:** состояние восстанавливается из бэкапа; тестовая матрица даёт ожидаемые (или известные плохие) результаты.

### Phase 1. P0: безопасность и целостность данных (2–3 дня)

1. **Секреты в ревизиях.** Не хранить `revision.document` с ключами/PSK/паролями в открытом виде. Вариант: хранить hash + redacted metadata, полный документ собирать из зашифрованных полей; либо шифровать документ отдельным `Box`. Миграция для старых ревизий.
2. **Backup.** CSRF для импорта из UI; поле пароля автобэкапа; временная БД в `/data`, а не `/tmp`; убрать/увеличить tmpfs.
3. **Share-ссылки.** `max_uses` учитывается на странице/QR; после лимита — «недействительна».
4. **Статистика.** Исправить `RollupTraffic`: полные часовые/суточные корзины, идемпотентность, тесты на несколько прогонов; totals по всем, а не top-N; retention.
5. **Цепочки.** Create/update/delete применяют entry-узел; `reapplyEntryNodes` асинхронный; refresh списков тоже применяет.
6. **DoS логина.** Семафор Argon2 (2–4), лимит по username/IP до хэширования, глобальный лимитер не блокирует админа.
7. **WS 32 КБ.** `SetReadLimit` 8 МБ + лимит размера apply-документа; тест большого документа.
8. **DeleteLink / несколько звеньев.** Per-link сервисы или явный запрет второго link; очистка цепочек; применение узлов.

**Приёмка:** тесты; на стенде: импорт бэкапа из UI, автобэкап, share после лимита, 7d/30d статистика, создание цепочки без ручного apply.

### Phase 2. Split tunneling v2 (2–3 дня)

**Причина текущей поломки:** TT-клиент добавляет `ip rule 30801: from all lookup 880`, который перехватывает весь трафик; nft-метки direct не имеют правила в main. Плюс `vpn_out` маркирует host-трафик как proxy, ломая SSH/agent/панель при публичном адресе.

**Целевая схема:**

- `nft` mark: `1` = proxy, `2` = direct, `0` = local/return.
- `ip rule`:
  - `30688` — fail-open: `fwmark 0x1 lookup main` (динамически, пока туннель лежит).
  - `30689` — `fwmark 0x0/0xffffffff lookup main` (unmarked/local/return).
  - `30690` — `fwmark 0x2 lookup main` (direct).
  - `30691` — `fwmark 0x1 lookup 880` (proxy).
  - `30700` — существующие sport-исключения панели/AWG.
- `vpn_mark` (prerouting): panel/AWG/tt0/VPN-subnet → return; proxy-сеты → mark 1; direct-сеты → mark 2; в `ru-direct` неизвестное → 1, в `blocked-only` → 2.
- `vpn_out` (output): весь host-трафик (панель, агент, SSH, TT endpoint, DNS) → mark 2/main. Клиентский трафик идёт через prerouting, не через output.
- `VPNSubnet` передаётся панелью (подсеть AWG) и исключается из proxy; fallback `10.66.0.0/16`.
- fail-closed: reject mark 1 в forward/output; direct (2) не блокируется.
- fail-open: `ip rule 30688` отправляет mark 1 в main; при восстановлении правило снимается.

**Работа:**
- `internal/agent/routing.go`: новые константы, `renderRouting`, `applyRouting`, `setTunnelDown`, `setPolicyRules`, `setFailOpenRule`; тесты на рендер.
- `internal/panel/routing.go`: `VPNSubnet` из AWG-сервиса.
- Проверка на entry-node: `ip rule`, `nft` chain, `ip route get ... mark`, host `curl` (direct), клиент direct/proxy, SSH/panel/agent.
- Откат: старый агентский образ/бинарник и сохранённый ruleset.

**Приёмка:** RU/direct-сайты с клиента видят домашний IP; proxy-сайты — IP выхода; SSH/панель/агент не рвутся; fail-closed/fail-open работают.

### Phase 3. Multi-exit и балансировка нагрузки (5–7 дней)

**Модель:**
- `chain` может ссылаться на несколько `link` (выходов). Добавить `chain_exit` (`chain_id`, `link_id`, `priority`, `weight`, `enabled`) или использовать `chain_link` + поля.
- `client_assignment` (`profile_id`, `link_id`, `assigned_at`, `reason`, `manual`).
- `exit_health` (`link_id`, `rtt_ms`, `download_mbps`, `upload_mbps`, `cpu_percent`, `load1`, `rx_bps`, `tx_bps`, `checked_at`).

**Data plane:**
- На входе — отдельный TT client на каждый выход: контейнер `vpnpanel-tt-client-<linkID>`, TUN `tt0..ttN`, таблица `880+N`, mark `0x10+N`.
- `awg0` остаётся один; клиенты подключаются к входу. `nft` в prerouting: `ip saddr <client_ip> meta mark set <exit_mark>`; per-client mapping в routing doc.
- Return-трафик: VPN subnet → direct/main.
- DNS: для proxy-домена клиента резолв идёт через его exit (DoH через `ttN`/bind-to-device), а не через SOCKS 1080.

**Измерения:**
- Агент входа раз в 60–120 с делает замер через каждый `ttN`: небольшой HTTPS-download (1–5 МБ) + RTT/потери; результат — `download_mbps`, `rtt_ms`.
- Агент выхода отдаёт CPU/load/сетевые счётчики и метрики TT endpoint (`127.0.0.1:1987`).
- Панель считает score: `capacity * (1 - load) / (rtt + penalty)`; хранит историю.

**Планировщик:**
- Режимы: `manual`, `failover` (как сейчас), `balanced`.
- Balanced: новым клиентам — лучший выход; существующие — мигрируют только при простое/переподключении или при перегрузе с hysteresis; лимит миграций.
- Failover: при 3 неудачах выхода — переназначить клиентов на здоровые; вернуть при восстановлении (если не manual).
- UI: тумблер «Балансировка», веса/приоритеты, текущая нагрузка, закрепление клиента за выходом.

**Приёмка:** два выхода на exit-node-1/NL; распределение клиентов; падение одного выхода; возврат; отсутствие утечек direct-трафика; метрики в UI.

### Phase 4. GUI redesign (7–10 дней)

**Дизайн-система:**
- Токены: цвета, типографика, spacing, радиусы, тени, motion; light/dark/auto; `prefers-reduced-motion`.
- Компоненты: Button, Input, Select, Switch, Badge, Card, Modal/Sheet, Toast, Table/Cards, Tabs, Skeleton, EmptyState, ErrorState, ConfirmDialog, CopyField (с fallback), QR.
- Сетка: 360/768/1024/1440; fluid; container queries; sidebar → bottom nav/drawer; таблицы → карточки на мобильном.

**Real-time:**
- `GET /api/stream` (SSE) с событиями: `node.heartbeat`, `client.traffic`, `exit.health`, `job.progress`, `event`, `chain.failover`.
- Fallback polling при обрыве; индикатор соединения.
- Графики: SVG/canvas, ResizeObserver, tooltips, плавные переходы, диапазоны 1h/24h/7d/30d; отдельные ряды rx/tx; per-client/per-exit.
- Топология: слоистый граф «клиенты → вход → выходы → интернет», live throughput/latency на рёбрах, статусы, drag/zoom, подсветка пути клиента; анимация трафика; без тяжёлых зависимостей (собственный SVG-布局).
- Анимации: page fade/slide, number counters, skeleton, chart morph, edge pulse; не мешать работе.

**UX:**
- Онбординг: setup с QR TOTP, recovery-коды (скачать/копировать с fallback).
- Узлы: install log, retry, update agent, cert expiry, метрики live.
- Клиенты: add profile на другой узел, share TTL/uses, revoke confirm, download без мёртвой ссылки.
- Цепочки: multi-exit, режимы, failover, балансировка, статус.
- Маршрутизация: списки, правила, пробник, объяснение решения, «почему direct/proxy».
- Глобальные: 401 → login, toasts, confirm для destructive, клавиатура/Esc, focus trap, ARIA, контраст.

**Приёмка:** Lighthouse/a11y, ручная проверка 360/768/1440, SSE reconnect, графики 24h, граф, отсутствие layout shift, все действия работают по HTTP (copy fallback).

### Phase 5. Надёжность, наблюдаемость, релиз (3–5 дней)

- Retention: `client_stat`, `revision`, `event`, `audit_log`, `share_link`, `node_metric`; настройки.
- Jobs для долгих операций; прогресс; идемпотентный reconcile; lock apply.
- Watchdog агента: ping/pong, `last_seen`, offline через 90 с; очистка nft/ip rule при остановке.
- Cert lifecycle: renewal, reissue, UI-предупреждения; bootstrap-токен.
- Health/metrics endpoint (Prometheus) для панели и агента.
- CI: staticcheck, govulncheck, npm audit, ESLint, frontend tests, integration с Docker; SHA-pinned actions.
- Supply chain: checksums AWG, TT на всех arch, digest-pinned base images.
- Docs: OpenAPI полный, security.md/checklist/architecture/README; SECURITY.md, CONTRIBUTING, changelog.

## 4. Тестовая матрица

| Сценарий | entry-node | exit-node-1 | exit-node-2 |
|---|---|---|---|
| SSH/панель/агент | да | да | да |
| AWG handshake | да | — | — |
| Direct RU (2ip.ru) | client IP = home | — | — |
| Direct game | client IP = home | — | — |
| Proxy (ifconfig.me) | client IP = exit | — | — |
| DNS proxy | direct/proxy по домену | — | — |
| fail-closed | proxy blocked, direct works | — | — |
| fail-open | proxy direct (leak warning) | — | — |
| Multi-exit balance | clients split | load | load |
| Exit down | reassign | — | — |

## 5. Риски

- Потеря SSH/панели при неверных `ip rule` — смягчение: pref 30689 main, host output direct, сохранённый ruleset, rollback.
- TT-клиент может пере-добавлять `from all lookup 880` — наши правила с меньшим pref перекрывают; проверить после reconnect.
- Несколько TT-клиентов на входе — ресурсы/порты/таблицы; лимит выходов (например, 4).
- Измерение скорости расходует трафик — интервал/размер настраиваемые, по умолчанию 1 МБ раз в 2 мин.
- Миграция клиентов между выходами рвёт сессии — только по простою/переподключению, hysteresis.
- GUI-редизайн большой — делать компонентами, не ломая API; feature flags.

## 6. Definition of Done

- Все P0-пункты закрыты, есть тесты/регрессии.
- Split tunneling подтверждён на живом клиенте: direct RU = домашний IP, proxy = выход.
- Балансировка работает на двух выходах, failover и возврат.
- GUI проходит 360/768/1440, real-time графики и граф, все действия доступны.
- Нет регрессий SSH/панели/агента; есть rollback и документация.

## 7. Live-статус routing v2 (entry-node)

**2026-12-01 07:15 UTC.**

- Агент: `vpnpanel-agent:routing2`, версия `0.1.0-routing2` (commit `aa12379`).
- Старый контейнер сохранён: `vpnpanel-agent-old-<TS>` (образ `vpnpanel-agent:0.1.0`).
- Бэкап: `/opt/vpnpanel/backups-routing/<TS>/` (`vpnpanel.old`, `state`, `applied.json`, `nft.rules`, `ip.rule`, `table880.route`, `agent-container.json`, `vpnpanel.db.bak`).
- `ip rule`: `30689 fwmark 0 -> main`, `30690 fwmark 0x2 -> main`, `30691 fwmark 0x1 -> 880`.
- `nft vpn_mark`: direct-сеты -> `0x2`, proxy -> `0x1`, `iifname tt0`/VPN subnet -> `0x2`, `vpn_out` весь -> `0x2`.
- Host `curl https://ifconfig.me` -> `203.0.113.10` (домашний IP), туннель не задействован.
- Synthetic client `10.66.1.200`:
  - proxy `ifconfig.me` -> `198.51.100.20`, conntrack reply через `172.16.0.2` (TT);
  - direct `2ip.ru` IP -> conntrack reply через `192.168.0.10` (main, домашний выход);
  - DNS через `10.66.1.1` резолвит оба домена, dyn_direct4/dyn_proxy4 пополняются.
- Реальный клиент `10.66.1.4` остался на связи, handshake и transfer растут.
- SSH, панель `/api/health`, агент — в порядке.

### Откат

```sh
TS=$(sudo cat /opt/vpnpanel/backups-routing/LAST_SWITCH)
sudo docker rm -f vpnpanel-agent
sudo docker rename vpnpanel-agent-old-$TS vpnpanel-agent
sudo docker start vpnpanel-agent
LATEST=$(sudo cat /opt/vpnpanel/backups-routing/LATEST)
sudo install -m 755 /opt/vpnpanel/backups-routing/$LATEST/vpnpanel.old /opt/vpnpanel/agent/vpnpanel
sudo nft delete table inet vpnpanel
sudo nft -f /opt/vpnpanel/backups-routing/$LATEST/nft.rules
for p in 30688 30689 30690 30691; do for i in 1 2 3; do sudo ip rule del pref $p 2>/dev/null || break; done; done
```

После отката старый агент при следующем apply вернёт прежние правила; при необходимости подождать 5 минут или перезапустить агент.

### Осталось по Phase 2

- Собрать/выкатить панель с `VPNSubnet` (сейчас агент использует fallback `10.66.0.0/16`).
- Проверить fail-closed/fail-open на живом клиенте.
- DoH/DNS для proxy-доменов через выбранный выход (сейчас fallback direct — утечка DNS).
- Multi-exit: per-exit TT client/iface/table/mark, client→exit mapping.

## 8. Live P0 deployment (2026-12-01, entry-node)

- Панель: `vpnpanel:0.1.0`, commit `4b3624f` (P0 + stats backfill + one-transaction nft populate).
- Агент: `vpnpanel-agent:routing3`.
- Ревизии: старые документы очищены от секретов при старте (41 ревизия; проверка `PrivateKey`/`PresharedKey`/`key_pem`/`password =` — 0 совпадений).
- Статистика: одноразовый backfill за 7 дней, `setting stats.rollup_v2=done`; часовые/суточные коробки пересчитаны из минут. Данные старше 7 дней восстановить нельзя (минуты удалены), 30-дневный график частично остаётся старым.
- nft: `direct4` 7427 интервалов (из 8691 CIDR), `proxy4` 21082 (из 27526). Причина падения apply: старый код добавлял чанки отдельными `nft add element`; пересекающиеся подсети (195.62.x) в nft 1.1.3 ломали инкрементальную транзакцию. Новый код пишет `add element` в один `nft -f`.
- DNS-прокси: `10.66.1.1:53` слушает; synthetic client: direct — через main/домашний IP, proxy — через TT/выход; реальный клиент .4 на связи.
- Rollback-теги: `vpnpanel:0.1.0-backup-20261201-074024` (исходная), `vpnpanel:0.1.0-p0-saved`, `vpnpanel:0.1.0-stats-saved`; агент `vpnpanel-agent:routing2`/`routing3`; старые контейнеры сохранены.
- Пре-редакционные копии БД удалены. `applied.json`/state агента содержат ключи по назначению и остаются root-only.
- Известные хвосты: `blocked-domains` при старте может получить TLS timeout (старый список сохраняется, retry); вкладку панели нужно перезагрузить после обновления (старый JS без обработчика 401); fail-open на живом клиенте ещё не проверялся.

## 9. Phase 3 live multi-exit (2026-12-01)

- Миграция 9: `chain.balance`, `chain_link.weight/enabled`, `client_exit`,
  `exit_health`; старый одиночный сервис `tt-client` удалён из БД.
- Агент `vpnpanel-agent:routing8`, панель `vpnpanel:0.1.0-phase3g`
  (commit `297b2ad`). Теги `vpnpanel:0.1.0` и `vpnpanel-agent:0.1.0`
  указывают на новые образы; старые сохранены как `*-pre-phase3` и
  `vpnpanel-old-phase3*`/`vpnpanel-agent-old-*` (routing3–7).
- Агент при старте читает `applied.json` и восстанавливает ip rule/маршруты/nft
  после перезагрузки узла.
- Каждый выход — отдельный TT-клиент в bridge-сети:
  `vpnpanel-exit-<linkID>` (`172.30.<linkID>.0/24`, контейнер `.2`),
  хост-таблица `880+linkID`, метка `0x10+linkID`, правило `31000+linkID`.
  На стенде: SW = link 2 / mark `0x12` / table 882 (default), NL = link 1 /
  mark `0x11` / table 881.
- Host-NAT: клиентский трафик, уходящий в exit-мост, исключён из MASQUERADE
  правилом `ip saddr <VPN> oifname "br-*" return` (комментарий
  `vpnpanel-exit-nat`). NAT делает выходной узел; иначе обратный пакет
  приходит на bridge-IP и ломается по портам.
- Классификация nft ограничена `ip saddr <VPNSubnet>`: return-трафик из
  интернета больше не попадает под default-proxy. Это был реальный баг:
  ответы direct-сайтов уходили в туннель и получали случайные source-порты.
- Проверено на живом временном AWG-клиенте: proxy `ifconfig.me` -> IP выхода,
  direct `ya.ru`/`mail.ru` -> 302 через домашний IP.
- Health probe (`exit.probe`, SO_MARK): TCP-доступность раз в минуту,
  скорость — 512 КБ раз в 5 минут; `exit_health` хранит последнюю скорость.
  На стенде NL 6–14 Мбит/с, SW 13–17 Мбит/с.
- Балансировка: 7 профилей распределены по ёмкости (2 NL / 5 SW при текущих
  измерениях); при остановке NL TT-сервера все клиенты переехали на SW
  (fail-closed блокирует mark `0x11`), после восстановления NL часть
  клиентов вернулась. Ручное закрепление профиля за выходом работает
  через API.
- NL-выход после перезапуска TT-сервера снова форвардит трафик; synthetic
  direct/proxy и временный реальный AWG-клиент проходят.
- Ограничения: планировщик считает профили, а не активный трафик; за проход
  делает не более двух миграций; manual-закрепления не двигаются; NL
  проверен, но остаётся менее стабильным, чем SW.

## 10. Phase 4: GUI redesign и мультипрофили (начало)

### Мультипрофили

- Migration 10: `profile.label` — человекочитаемое имя профиля
  («телефон», «ноутбук»).
- `POST /api/clients/{id}/profiles` принимает `node_id`, `label`,
  `obfuscation`; проверяет роль/online узла, создаёт профиль, применяет узел
  и при ошибке удаляет профиль из БД.
- В карточке клиента можно добавить несколько профилей на разные входные
  узлы; у каждого свои ключи, адрес, статистика и QR/конфиг.
- Первый профиль нового клиента получает метку «Основной».

### Интерфейс (первый проход)

- Адаптивный каркас: мобильная горизонтальная навигация, перенос topbar,
  таблицы со скроллом, сетки 360/768/1440.
- Анимации страниц/карточек/модалок, live-индикатор, `prefers-reduced-motion`.
- Обзор: живые метрики узлов/клиентов/выходов, трафик за 24 часа (RX/TX),
  топ клиентов и события; обновление 10–60 секунд.
- Статистика: раздельные RX/TX-графики, live-обновление.
- Топология: SVG-граф входы → выходы с толщиной по весу, пунктиром активной
  цепочки, health/нагрузкой и числом клиентов.

### Дополнение Phase 4 (live, 2026-12-01)

- В карточке клиента появился выбор выхода для каждого профиля:
  «автоматически» или ручное закрепление. Ручное закрепление помечается
  бейджем и не двигается планировщиком.
- Migration 11: `exit_sample` — история RTT/скорости/CPU каждого выхода.
- `GET /api/exits/history` отдаёт точки за период; в топологии у каждого
  выхода рисуется мини-график throughput за последние ~72 минуты.
- Панель `vpnpanel:0.1.0-phase4c` (commit `ad403dc`), schema 11.

### Дополнение Phase 4 (интерактивный граф и аналитика)

- Граф стал интерактивным: клик по линии/Enter выбирает звено, подсвечивает
  его и открывает карточку с health, числом клиентов, весом и endpoint.
- Добавлена аналитика выходов: период 6/24 часа, графики throughput,
  RTT/CPU/load, число клиентов; данные из `exit_sample`.
- Панель `vpnpanel:0.1.0-phase4d` (commit `94e9038`).

### Завершение Phase 4

- Массовые действия: выбор профилей, групповое удаление, групповое
  закрепление за выходом, снятие выбора.
- Жёсткое удаление профиля (`DELETE /api/profiles/{id}`) с применением узла.
- Поиск по клиентам (имя, заметка, адрес, метка, узел) и по узлам.
- Карточки узлов: сводка online/entry/exit/errors, ресурсные полосы CPU/RAM/disk.
- Экспорт истории выходов в CSV.
- Панель `vpnpanel:0.1.0-phase4g` (commit `c5e4202`), schema 11.
- Клиенты переделаны в компактный список: один раскрытый клиент, строки
  профилей, меню действий, ленивая загрузка топологии (30 с только при
  открытой карточке), поиск и массовые операции сохранены.

Phase 4 в запланированном объёме закрыт. Дальше — только опциональные
улучшения: настройка порогов балансировки, выгрузка метрик, тонкая
клавиатурная доступность.

### Live-проверка мультипрофилей (2026-12-01)

- Панель `vpnpanel:0.1.0-phase4b` (commit `f77fe7c`), агенты
  `vpnpanel-agent:routing8`; миграция 10 применена (schema 10).
- Временный клиент создан через API, добавлен второй профиль на тот же
  входной узел:
  - `Основной` / `10.66.1.9`;
  - `phone` / `10.66.1.10`;
  - AWG peers: 9 → после удаления тестового клиента снова 7.
- Профили, созданные до миграции, имеют пустую метку и показываются в UI как
  «Профиль»; новые получают метку при создании.
- Переименование существующего профиля проверено через `PATCH /api/profiles/{id}`.
- Тестовый клиент, сессия и профили удалены; `client_exit`/peers очищены.

## 11. Redesign: blindtyping + Obsidian graph (2026-12-01)

- Тёмная тема по умолчанию: палитра `#22272e / #272e35 / #4895ef / #cbd0df`,
  моноширинная типографика, компактный сайдбар, группы навигации.
- Старый `auto` один раз переводится на `dark`; явный light/dark сохраняется.
- Топология переделана в Obsidian-подобный force-graph:
  - тёмный canvas с сеткой, свечением узлов и связей;
  - входы — синие, выходы — зелёные/красные;
  - перетаскивание узлов, pan, zoom колесом, кнопки +/−/сброс;
  - hover подсвечивает соседей, клик по связи открывает детали;
  - активная цепочка — пунктир, толщина связи зависит от веса.
- Панель `vpnpanel:0.1.0-phase5e` (commit `eac800e`).
- Проверено: proxy `.3` → NL-IP, direct → 302; сессия браузера и туннель
  после визуальной проверки удалены.

### Исправление: пропадание вкладки при клике по ноде

- Причина: обработчик перетаскивания читал `drag.current!`/`pan.current!`
  внутри асинхронного updater'а React. Если pointerup очищал ссылку раньше,
  updater падал с `null`, и React размонтировал всё дерево.
- Исправление: id/смещения и pan-координаты копируются в локальные переменные
  до `setState`; pointer capture обёрнут в try/catch.
- Добавлен `ErrorBoundary`: ошибка рендера страницы показывает карточку с
  кнопкой перезагрузки, а не пустой экран.
- Проверено в браузере: клики и drag узлов, повторные клики, console errors — 0.
- Панель `vpnpanel:0.1.0-phase5f` (commit `c64141c`).

### Топология: масштаб без колеса

- Wheel-zoom убран: колесо больше не перехватывается и прокручивает страницу.
- Масштаб графа — только кнопками `+ / − / Сброс`, перетаскивание узлов
  и hover-подсветка сохранены.
- Панель `vpnpanel:0.1.0-phase5g` (commit `c65e1e1`).

## 12. Живой граф: клиенты и скорости (2026-12-01)

- `/api/topology` отдаёт `client_profiles`: имя клиента, метку, адрес,
  online, последнее рукопожатие, трафик и текущие скорости `rx_bps/tx_bps`
  (биты/с).
- `client_stat` собирается каждые 10 секунд; скорости считаются по двум
  последним срезам. Retention срезов — 48 часов. Топология обновляется раз в 5 секунд.
- На графе:
  - входы — синие, выходы — зелёные/красные, клиенты — светлые узлы;
  - клиент появляется при online и исчезает при отключении;
  - при перераспределении профиля клиент переезжает к новому выходу
    с анимацией;
  - на узлах видны текущая скорость и число клиентов;
  - на каналах — текущая скорость трафика, в карточке — скорость probe,
    RTT, CPU/load, вес и endpoint.
- Клик по узлу/каналу: фокус с плавным зумом и всплывающая карточка.
  Клик по пустому месту сбрасывает фокус, зум и карточку.
- Панель `vpnpanel:0.1.0-phase6m` (commit `74af29e`).
- Онлайн клиента определяется последним рукопожатием AWG; окно 150 секунд.
- Граф стал слоистым: вход → выходы → клиенты, каждая следующая нода
  дальше от входа; масштаб автоматически подгоняется по крайним узлам.
- Hit-area канала расширена до 22 px, прямоугольный focus заменён пунктирным
  кольцом вокруг ноды.
- Ручной зум/pan сохраняется при обновлениях и переходах между вкладками
  до кнопки «Сброс» или перезагрузки страницы.
- Успешный probe выхода снимает устаревший `failed` у звена: state
  отражает фактическую доступность, а не результат первого применения.
- Выбор «автоматически» не превращается в ручное закрепление: профиль
  остаётся в балансировке (`manual=false`), в списке показывается текущий
  выход. Снятие закрепления сразу запускает перераспределение.
- Меню действий профиля не обрезается карточкой: раскрывается поверх
  соседних карточек и вверх у нижнего края окна.
- Проверено в браузере: клиенты online, скорости в Mbps/Kbps, popover
  узла/канала/клиента, фокус с зумом, сохранение ручного масштаба,
  сброс по пустому месту, отсутствие console errors.
