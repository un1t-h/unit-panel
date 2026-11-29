# Уточнённая архитектура (версия после этапа 0)

Документ дополняет ТЗ с учётом результатов `docs/research.md` и решений `docs/decisions.md`.
Он фиксирует только то, что меняется или уточняется относительно ТЗ.

**Область v1:** клиентский протокол — только **AmneziaWG**; межсерверный — **TrustTunnel**.
Xray/Reality исключён (ADR-021).

---

## 1. Компоненты

```
┌─────────────────────────── панель (control plane) ───────────────────────────┐
│  HTTP API + React SPA (go:embed)    планировщик (списки, бэкапы, ревизии)     │
│  SQLite (WAL) + миграции            внутренний CA (агенты + TLS звеньев)     │
│  WebSocket-хаб (mTLS)               генераторы конфигов (awg / tt)           │
└───────────────▲──────────────────────────────────────────────▲───────────────┘
                │ исходящий mTLS WebSocket (JSON)              │ тот же канал
        ┌───────┴────────┐                              ┌──────┴─────────┐
        │ агент узла A   │                              │ агент узла H   │
        │ (контейнер)    │                              │ (контейнер)    │
        └───────┬────────┘                              └──────┬─────────┘
                │ Docker API (сокет)                           │
   ┌────────────┴─────────────┐                  ┌──────────────┴───────────────┐
   │ awg (51820/udp)          │                  │ awg (51820/udp)              │
   │                          │                  │ tt-client (TUN + SOCKS)      │
   └──────────────────────────┘                  │ dnsmasq (53 на VPN-адресе)   │
                                                 └──────────────┬───────────────┘
                                                                │ TrustTunnel (443/tcp+udp)
                                                     ┌──────────▼───────────────┐
                                                     │ агент узла B             │
                                                     │ tt-endpoint              │
                                                     └──────────────────────────┘
```

Все VPN-контейнеры создаёт **агент** по ревизии; панель не имеет доступа к Docker напрямую.
Сеть: data plane — `network_mode: host` (ADR-007), панель — bridge с публикацией портов
(`ports: <адрес>:8443:8443`, `:8444:8444`), агент — bridge.
На входном узле без цепочки (узел A) контейнер один — `awg`.

---

## 2. Потоки

| Поток | Путь | Кто решает |
|---|---|---|
| Клиент Amnezia → A | UDP 51820 → awg → NAT узла A | awg-контейнер |
| Клиент → H | UDP 51820 → awg на H | awg-контейнер |
| H → B | tt-client (TUN, table 880 + fwmark) ⟷ tt-endpoint B | nftables + ip rule на H |
| DNS клиентов H | резолвер на VPN-адресе H → локально или через цепочку | dnsmasq + nftset |
| Панель ↔ агенты | исходящий mTLS WebSocket, порт 8443 | агент инициирует |
| Панель → узел (установка) | SSH, только этап установки/ремонта | панель инициирует |

---

## 3. Модель данных (уточнения к §5 ТЗ)

Добавлено к перечисленному в ТЗ:

- `Node`: `agent_version`, `protocol_version`, `os`, `arch`, `resources_json`, `last_seen`,
  `cert_serial`, `ssh_host_fingerprint`, `panel_endpoints` (список адресов панели у агента).
- `Service`: `revision_id`, `container_name`, `healthcheck`, `image_digest`, `state`
  (`desired|starting|running|failed|stopped`), `last_error`.
- `Link`: `tt_username`, `tt_password_secret_id`, `server_cert_secret_id`, `port`,
  `mtu`, `listen_mode` (`tun|socks`), `health`, `last_handshake_at`.
- `Chain`: `mode` (`ru-direct|blocked-only`), `on_failure` (`fail-closed|fail-open`),
  `dns_upstreams`, `mtu`.
- `Client`: `enabled`, `traffic_limit_bytes` (nullable), `expires_at` (nullable),
  `created_from_ip`, `notes`.
- `Profile` (новое): профиль клиента на конкретном входном узле — `protocol` (`awg`),
  `obfuscation_profile` (`compat|awg3`), `config_json`, `secret_id`, `revoked_at`,
  `share_token` (для страницы передачи).
- `Service` (реализовано): сервис узла (`awg0`), порт, протокол, подсеть, MTU,
  профиль обфускации, зашифрованный приватный ключ, параметры, состояние.
- `Revision` (реализовано): номер, sha256, документ ревизии, статус применения, ошибка.
- `ShareLink`: хэш токена, профиль, срок действия, лимит и счётчик использований.
- `ClientStat`: срез трафика профиля (rx/tx, время рукопожатия).
- `Revision`: `node_id`, `number`, `sha256`, `document_json`, `applied_at`, `status`, `error`.
- `ListSource` / `ListVersion`: url, sha256, fetched_at, entries_count, license, previous_version.
- `PortAllocation`: (node_id, port, proto) → service_id.
- `Event`, `EventDelivery` (задел под Telegram), `StatMinute/Hour/Day`, `Backup`,
  `AdminUser` (argon2id, totp_secret, recovery_codes), `AuditLog`, `Session`.

Инварианты (кроме перечисленных в ТЗ):
- у узла не более одного сервиса на пару (порт, протокол);
- профиль клиента ссылается на существующий входной узел и активную цепочку либо «прямой выход»;
- ревизия с `status=failed` не становится текущей;
- цепочка без `exit`-узла не может быть применена;
- сертификат узла не может быть просрочен на момент применения (проверка времени).

---

## 4. Структура репозитория

```
cmd/vpnpanel/            main.go (panel|agent|version)
internal/panel/          api, auth, ca, scheduler, backup, workspace
internal/agent/          wsclient, reconcile, docker, health, stats, net (nftables/ip rule)
internal/domain/         сущности, валидации, инварианты
internal/protocol/       типы сообщений панель↔агент, версия протокола
internal/adapters/awg/   генерация конфигов, парсинг awg show dump
internal/adapters/tt/    генерация vpn/hosts/credentials/rules.toml, tt-ссылка
internal/adapters/share/ QR, vpn://-ссылка, .conf
internal/routing/        правила, списки, пробник «куда пойдёт»
internal/store/          sqlite, миграции, репозитории
web/                     React + Vite, i18n
images/                  Dockerfile'ы awg/tt-endpoint/tt-client + versions.json
deploy/                  docker-compose (панель), install.sh
docs/                    research, decisions, architecture, routing, install, …
```

---

## 5. Этапы (соответствие §15 ТЗ)

| Этап | Что делаем | Проверка |
|---|---|---|
| 0 | research, decisions, architecture | этот документ |
| 1 | каркас: сборка, образ, БД/миграции, админ+2FA, оболочка UI, `install.sh` | панель ставится одной командой, доступ по выбранному способу |
| 2 | узлы и агент: мастер, предпроверки, установка Docker, регистрация mTLS, статус | чистые Ubuntu/Debian подключаются без рук, SSH/файрвол целы |
| 3 | A: awg + клиенты, QR, ссылки, страница передачи | приложение Amnezia подключается к A |
| 4 | цепочки: tt-endpoint B, tt-client H, сертификаты, звено | клиент H выходит с IP B, между узлами только TT |
| 5 | маршрутизация и fail-режимы, списки, пробник | ru-ресурс напрямую, остальное через B; DNS без утечки |
| 6 | статистика | трафик сходится, переживает перезапуски |
| 7 | бэкапы, экспорт, перенос в обе стороны | агенты на новой панели, клиенты не перенастраивались |
| 8 | укрепление, тесты, документация | чек-лист §17 |

---

## 6. Среда разработки и проверок

- Песочница сессии: только `python3`, `curl`, `git`. Портативные Go 1.27.4 и Node 22
  ставятся из официальных архивов без root (в этом проходе — в `/tmp/opencode/gotc` локально
  и `~/go-dist`, `~/node` на `стенд`); в репозиторий тулчейн не входит.
- `ssh <стенд>` — Debian 13, x86_64, 12 ядер, 31 ГБ RAM, sudo без пароля, Docker 29.10.
  Используется для Docker-сборок, интеграционных тестов и проверки `install.sh`
  на «чистой» машине.
