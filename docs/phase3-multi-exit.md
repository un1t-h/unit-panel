# Phase 3: multi-exit и балансировка

Статус: архитектура проверена на живом входном узле; код ещё не реализован.
Связанный план: `PLAN.md`, раздел Phase 3.

## 1. Что показала проверка

1. **Текущий single-client ломает соответствие chain → exit.**
   В БД цепочка может указывать на один выход, а единственный сервис `tt-client`
   перезаписан последним созданным звеном. На стенде цепочка ссылалась на один
   выход, а реальный трафик уходил через другой. Это же объясняет расхождение
   `endpoint_addr` в ревизии и фактического IP выхода.
2. **Bridge-схема на входе работает.**
   Второй TT-клиент был запущен в отдельной Docker-сети `172.30.99.0/24`
   (статический IP `.2`, `net.ipv4.ip_forward=1`, `/dev/net/tun`), host получил
   отдельные `ip rule`/таблицу/route, nft помечал тестового клиента, и трафик
   выходил через этот exit. `ifconfig.me` вернул IP выхода; conntrack показал
   return через bridge-IP. Текущие клиенты не пострадали.
3. **Host NAT нельзя оставлять широким.**
   Правило `10.66.1.0/24 MASQUERADE` переписывает source в bridge-IP до TT-клиента.
   Для схемы это допустимо (exit NAT-ит наружу), но нужно явно контролировать:
   либо `RETURN` по `-o <exit-bridge>`, либо отдельная политика NAT на exit.
4. **Один из exit-серверов не форвардит inner-трафик.**
   TT-клиент к нему подключается, TLS/туннель устанавливается, но forwarded
   пакет не доходит до интернета. FORWARD-accept, рестарт endpoint и проверка
   NAT/egress не помогли; второй exit работает. Это проблема exit-сервера/
   провайдера, не bridge-схемы. Панель должна помечать такой exit unhealthy и
   не назначать на него клиентов, пока он не исправлен.

## 2. Целевая схема

### Data plane на входе

- Один TT-клиент на каждый exit-link:
  - контейнер `vpnpanel-tt-client-<linkID>`;
  - Docker bridge `vpnpanel-exit-<linkID>`, subnet `172.30.<linkID>.0/24`;
  - статический IP контейнера `172.30.<linkID>.2`;
  - `Sysctls: net.ipv4.ip_forward=1`;
  - `/dev/net/tun`, caps `NET_ADMIN`, `NET_RAW`;
  - TUN `tt0` внутри netns контейнера, table 880 внутри netns.
- Host:
  - таблица `880 + index`, mark `0x10 + index`;
  - `ip rule pref 30692+ fwmark <mark> lookup <table>`;
  - `ip route replace default via 172.30.<id>.2 table <table>`;
  - NAT: не маскировать трафик, идущий в exit-bridge (либо `-o br-<id> RETURN`,
    либо отдельная цепочка).
- nft `vpn_mark`:
  - panel/AWG/VPN-subnet/return → direct/main;
  - direct-сеты → mark 2/main;
  - `map client_exit4 { type ipv4_addr : mark; }` — по IP клиента;
  - `ru-direct`: после direct-сетов `meta mark set ip saddr map @client_exit4`,
    ненулевая метка → return, иначе default proxy mark;
  - `blocked-only`: для `proxy4`/`dyn_proxy4` выставить метку из map, при 0 —
    default proxy mark; неизвестное → direct;
  - `vpn_out`: `meta mark != 0 return`, иначе direct mark 2 (нужно для probe,
    который ставит `SO_MARK`).
- fail-closed блокирует **все** proxy-метки; fail-open добавляет `ip rule` для
  каждой proxy-метки в main.
- DNS: per-client выбор выхода применяется к пакетам; DNS-резолв proxy-доменов
  должен идти через выбранный exit (DoH с `SO_MARK`/bind), а не через SOCKS 1080.

### Модель данных (migration 9)

```sql
ALTER TABLE chain ADD COLUMN balance INTEGER NOT NULL DEFAULT 0;
ALTER TABLE chain_link ADD COLUMN weight INTEGER NOT NULL DEFAULT 1;
ALTER TABLE chain_link ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;

CREATE TABLE client_exit (
  profile_id  INTEGER PRIMARY KEY REFERENCES profile(id) ON DELETE CASCADE,
  link_id     INTEGER NOT NULL REFERENCES link(id) ON DELETE CASCADE,
  assigned_at INTEGER NOT NULL,
  reason      TEXT    NOT NULL DEFAULT '',
  manual      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE exit_health (
  link_id       INTEGER PRIMARY KEY REFERENCES link(id) ON DELETE CASCADE,
  rtt_ms        INTEGER NOT NULL DEFAULT 0,
  download_kbps INTEGER NOT NULL DEFAULT 0,
  upload_kbps   INTEGER NOT NULL DEFAULT 0,
  cpu_percent   REAL    NOT NULL DEFAULT 0,
  load1         REAL    NOT NULL DEFAULT 0,
  checked_at    INTEGER NOT NULL DEFAULT 0,
  error         TEXT    NOT NULL DEFAULT ''
);
```

Старый сервис `tt-client`/контейнер `vpnpanel-tt-client` удаляется при переходе
на multi-exit; сервисы `tt-client-<linkID>` создаются заново.

### Панель

- `ensureTTClientForLink(entry, exit, link)` — сервис/контейнер/сеть/ip/iface/
  table/mark.
- `buildRevisionDoc` — по одному `tt-client` сервису на exit активной цепочки;
  routing doc содержит `exits` и `assignments`.
- `buildRoutingDoc` — `Exits` (link_id, iface, table, mark, container, network,
  network_ip) и `Assignments` (IP клиента → mark).
- Планировщик `balancer`:
  - раз в 30–60 с;
  - для chain с `balance=1` и >1 exit;
  - новые клиенты — на лучший exit;
  - существующие — только при down/overload, с hysteresis и лимитом миграций;
  - `manual` assignment не трогать;
  - при down exit — переназначить на здоровый; при восстановлении — вернуть
    по политике.
- `exit_health` заполняется:
  - TCP/RTT и probe с входного агента (команда `exit.probe`);
  - CPU/load/сеть с exit-агента;
  - ошибки/последняя проверка.
- Probe: Go `net.Dialer` + `SO_MARK` exit-метки; HTTPS-download 1–2 МБ через
  `ttN`; возвращает `rtt_ms`, `download_kbps`, `error`. `vpn_out` сохраняет
  ненулевую метку, иначе probe уйдёт direct.
- API/UI:
  - `PATCH /api/chains/{id}`: `link_ids`, `balance`;
  - `POST /api/clients/{id}/exit` / `DELETE` — ручное закрепление;
  - UI: exits, weights, balance toggle, per-exit live throughput, client exit.

### Агент

- `ServiceSpec`: `Network`, `NetworkIP`, `NetworkSubnet`, `Sysctls`.
- `ensureNetwork` (Docker API) и `NetworkingConfig` static IP.
- `routingConf`: `Exits []exitConf`, `Assignments map[string]int`.
- `renderRouting`: map `client_exit4`, per-exit ip rules/routes, direct/proxy/
  fail-open/fail-closed по всем меткам.
- `startHealth`: проверка каждого exit-контейнера/endpoint; all-down → fail
  mode; per-exit down сообщает панели (heartbeat/event).
- `exit.probe`: Linux-only; SO_MARK; no `SO_BINDTODEVICE` (не требует NET_RAW).
- Удаление старых single-client сервисов/контейнеров.

## 3. Порядок внедрения

1. Migration 9 + store-модели (`ChainExit`, assignments, health), без изменения
   data plane.
2. Агент: сети/static IP/sysctls, `Exits`/`Assignments`, map и ip rules; тест
   с одним exit (SW) и вторым тестовым (SW/NL) на стенде.
3. Панель: per-link `tt-client`, routing doc, удаление старого single-client.
4. Планировщик + API + минимальный UI (exits/balance/assign).
5. Probe/health + метрики; затем GUI-редизайн Phase 4.
6. На стенде: добавить второй link в chain, проверить direct/proxy, назначить
   клиентов, down/up exit, вернуть.

## 4. Риски

- Старый `tt-client` и новый per-exit не должны работать одновременно.
- Host NAT/bridge source; exit-сервер должен принимать private source/NAT-ить.
- NL-подобный exit может быть unhealthy; панель не должна на него назначать.
- Миграции клиентов рвут сессии — только при простое/переподключении.
- Docker-сети и статические IP требуют аккуратной очистки при удалении link.
- Probe расходует трафик; интервал/размер настраиваемые.

## 5. Live-факты (без реальных адресов)

- Bridge-exit на рабочем выходе: успешно, `ifconfig.me` = IP выхода, conntrack
  return через bridge.
- Второй exit: TT-клиент подключается, inner-трафик не форвардится; FORWARD
  accept и рестарт endpoint не помогли; SW-выход работает. Нужна проверка
  exit-сервера/провайдера.
- Временные сети/контейнеры/правила после проверки удалены; production не
  изменён, кроме перезапуска TT-endpoint на проблемном exit.

## 6. Реализовано (2026-12-01)

- Migration 9 и store-модели: веса/включение звеньев, `client_exit`,
  `exit_health`.
- Агент: Docker-сеть на выход, статический IP, `ip_forward`, per-exit
  таблицы/метки/правила, `Assignments`, fail-open/fail-closed по меткам.
- Панель: сервисы `tt-client-<linkID>`, routing doc с `exits`/`assignments`,
  удаление старого single-client, реконсиляция после старта.
- Планировщик: новые клиенты, миграция с упавшего выхода, пропорциональная
  балансировка по измеренной скорости и загрузке, ручное закрепление.
- Probe: `exit.probe` с `SO_MARK`, HTTPS 1 МБ, RTT/скорость.
- UI: выходы, веса, включение, балансировка, health и число клиентов.

### Найденные и исправленные ошибки

1. **Host-NAT ломал обратный путь.** Широкий MASQUERADE переписывал source
   клиента в bridge-IP до TT-клиента; exit возвращал пакет на bridge-IP,
   host-NAT менял source-порт, клиент отвечал RST. Исправление: исключение
   NAT для трафика `VPNSubnet -> br-*`.
2. **nft классифицировал return-трафик.** Ответы direct-сайтов не были
   в direct-сетах и попадали под default-proxy (ru-direct), уходили в туннель
   и ломались. Исправление: все правила выбора выхода применяются только к
   `ip saddr <VPNSubnet>`; return-трафик к клиентам идёт в main.
3. **Старый single-client не соответствовал цепочке.** Удалён; теперь
   активная цепочка — единственный источник истины для набора выходов.
