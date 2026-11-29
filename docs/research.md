# Этап 0. Исследование первоисточников

Дата проверки: **29.11.2026**. Все факты ниже взяты из первоисточников (GitHub-репозитории,
README, CONFIGURATION.md, релизы, исходный код) — ссылки в конце документа.
Пометка **TODO** означает, что утверждение нельзя проверить статически и его надо подтвердить
на живом стенде (этап 2–4).

> **Изменение объёма от 29.11.2026 (после приёмки этапа 0).**
> **Xray и Reality исключены из проекта.** Клиентский протокол в v1 — только AmneziaWG.
> Раздел 2 сохранён как след проведённой проверки (и как материал на случай возврата
> протокола), но в архитектуре, решениях и плане этапов он не используется.
> Следствия: маршрутизация становится чисто IP-ориентированной (домены — только через наш DNS),
> статистика по клиентам берётся из `awg show dump`, а второй контейнер на входном узле
> не нужен. См. ADR-021.

---

## 0. Сводка главных выводов

| Вопрос ТЗ | Итог |
|---|---|
| AmneziaWG: параметры обфускации | Подтверждено; набор **шире**, чем в ТЗ: помимо `Jc/Jmin/Jmax/S1/S2/H1–H4` есть `S3/S4`, `I1–I5`, `HeaderProtectionKey`, `ContentPaddingAddition`, тайминги, `RandomTrailers`, `DisableCookies` (AWG 3.x) |
| Совместимость с приложением Amnezia | Текущее приложение (5.1.1.10) само генерирует все параметры AWG 3.x — значит, они поддерживаются |
| Форматы импорта Amnezia | `[Interface]/[Peer]` конфиг (текст/файл), глубокие ссылки `vpn://` (base64url от zlib-сжатого JSON), QR |
| Xray Reality без домена | Подтверждено, но **протокол исключён из проекта** (ADR-021) |
| Xray: обязательные поля | В актуальной версии `settings.decryption` обязателен (для отключения — `"none"`); ключи из `xray x25519` = `PrivateKey` + `Password (PublicKey)` |
| TrustTunnel: самоподписанный сертификат | **Поддерживается**: сертификат встраивается в экспорт клиентского конфига и в `tt://`-ссылку; клиент принимает PEM в поле `certificate` |
| TrustTunnel: SOCKS/TUN у клиента | Поддерживается и то, и другое: `[listener.socks]` и `[listener.tun]` (MTU 1350, table 880, `ip rule`) |
| TrustTunnel: официальный Docker-образ сервера | Есть (`trusttunnel/trusttunnel-endpoint`), но **отстаёт**: в Docker Hub только `v1.0.33`, тогда как релиз — `v1.3.1` |
| TrustTunnel: Docker-образ клиента | Официального нет — собираем сами из подписанного релиза |
| Источники списков блокировок | Выбраны 3 источника с ежедневным обновлением, см. §5 |

---

## 1. AmneziaWG

### 1.1. Что это и в каком виде выпускается

- `amnezia-vpn/amneziawg-go` — пользовательская (userspace) реализация, MIT, активно
  обновляется (последний тег на 29.11.2026 — `v3.1.20261116`).
- `amnezia-vpn/amneziawg-linux-kernel-module` — модуль ядра, GPL-2.0 (`v3.1.*`).
- `amnezia-vpn/amneziawg-tools` — утилиты `awg`/`awg-quick`, GPL-2.0 (тег `v3.1.20260812`).
- Работа с интерфейсом: `amneziawg-go wg0` создаёт TUN и слушает UAPI-сокет
  `/var/run/amneziawg/wg0.sock`; конфигурируется через `awg`/`awg-quick` как обычный WireGuard.

**Решение по контейнеру:** userspace-версия (`amneziawg-go` + `amneziawg-tools`) внутри
контейнера. Модуль ядра не используем: он требует заголовков ядра хоста и вмешивается в
ядро сервера, что противоречит требованию «не мешать остальным сервисам».

### 1.2. Полный набор параметров (по README upstream, AWG 3.1)

`server-side` = значение обязано совпадать на сервере и клиенте; `client-side` = не обязано.

| Параметр | Тип / формат | Сторона | Смысл |
|---|---|---|---|
| `Jc` | int, рекомендация 4–12 | client-side | число junk-пакетов перед рукопожатием |
| `Jmin`, `Jmax` | int, `Jmin ≤ Jmax` | client-side | размер junk-пакетов; `Jmax` должен быть меньше MTU системы |
| `S1` | int | server-side | паддинг init-сообщения рукопожатия |
| `S2` | int | server-side | паддинг response-сообщения |
| `S3` | int | server-side | паддинг cookie-сообщения |
| `S4` | int | server-side | паддинг транспортных пакетов |
| `H1`–`H4` | `x` или `x-y`, `x ≤ y` | server-side | заголовки (тип пакета) init / response / cookie / transport |
| `I1`–`I5` | строка тегов | client-side | «фирменные» пакеты перед рукопожатием, порядок I1→I5 |
| `HeaderProtectionKey` | base64 key | server-side | шифрование низкоэнтропийных полей заголовка; требует `S1–S4 ≥ 12` |
| `ContentPaddingAddition` | uint32 или диапазон | client-side | дополнительный паддинг содержимого |
| `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts` | uint32 / диапазон, сек | client-side | тайминги WG |
| `RandomTrailers` | bool | server-side | случайный «хвост» пакета (AWG 3.1+) |
| `DisableCookies` | bool | client-side | запрет cookie-ответов (снижает узнаваемость при активном зондировании, но убирает защиту от флуда) |

Синтаксис значений `I1–I5`: `<b 0x…>` — байты, `<r N>` — случайные байты, `<rd N>` — цифры,
`<rc N>` — буквы, `<t>` — 4-байтовый UNIX-таймстамп. Пример: `<b 0x12000000><r 64>`.

**Расхождение с ТЗ:** в ТЗ перечислены только `Jc/Jmin/Jmax/S1/S2/H1–H4`. Фактически протокол
ушёл вперёд (AWG 3.x). Вывод: генератор панели должен уметь оба профиля — см. §1.4.

### 1.3. Совместимость с приложением Amnezia (важно)

Приложение Amnezia (последний релиз **5.1.1.10** от 19.11.2026) содержит серверный шаблон
конфига клиента `client/server_scripts/awg/template.conf`, в котором присутствуют **все**
параметры AWG 3.x: `S3`, `S4`, `I1–I5`, `HeaderProtectionKey`, `ContentPaddingAddition`,
`RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`,
`RandomTrailers`, `DisableCookies`. Старый шаблон `awg_legacy/template.conf` содержит только
`Jc/Jmin/Jmax/S1/S2/H1–H4/I1–I5`.

Вывод: **современное приложение принимает расширенный набор.** Но конфиг, сгенерированный для
`awg_legacy`, работает всегда, а расширенный — только на свежих клиентах. Поэтому нужен выбор
профиля (см. decisions ADR-008).

### 1.4. Форматы экспорта для клиента

1. **Нативный конфиг** `[Interface] / [Peer]` — ровно то, что генерирует само приложение
   (см. шаблон выше). Ключевые строки `[Interface]`: `Address`, `DNS`, `PrivateKey`, параметры
   обфускации; `[Peer]`: `PublicKey`, `PresharedKey`, `AllowedIPs = 0.0.0.0/0, ::/0`,
   `Endpoint`, `PersistentKeepalive`. Приложение определяет формат по содержимому
   (`[Interface]` + `[Peer]`, наличие `Jc` = AmneziaWG).
2. **Глубокая ссылка `vpn://`** — по коду `ImportController` приложения: префикс `vpn://`
   отбрасывается, остаток декодируется как **base64url без паддинга**, затем при необходимости
   распаковывается zlib; внутри JSON с массивом `containers` (описание протокола и конфига).
3. QR-код — носитель одного из двух предыдущих форматов.

**Решение:** в v1 отдаём файл `.conf` + QR с тем же текстом, `vpn://` — как дополнительный
формат, если на этапе 3 удастся воспроизвести структуру JSON по коду приложения без
экспериментов на живом клиенте (**TODO** этапа 3).

### 1.5. Серверная часть

Сервер = обычный WireGuard-сервер плюс параметры обфускации. Панель генерирует:
`PrivateKey` сервера, `ListenPort` (по умолчанию 51820/udp), `Address` внутренней подсети
(например `10.66.0.1/24`), по пиру на клиента: `PublicKey`, `PresharedKey` (опционально),
`AllowedIPs = 10.66.0.N/32`. `MTU` по умолчанию 1280–1380 (вложенные туннели, см. §6).

Статистика: `awg show <if> dump` — по пиру `rx/tx` байты, `latest handshake`, `endpoint`.
Этого достаточно для раздела 12 ТЗ (счётчики + «подключён/нет»).

---

## 2. Xray (VLESS + Reality) — исключено из проекта

Актуальный релиз: **v26.11.9** (09.11.2026), MPL-2.0. Раздел оставлен как результат проверки
этапа 0; в v1 проекта не используется (ADR-021).

### 2.1. Ключи

`xray x25519` печатает три строки (проверено по исходнику `main/commands/all/curve25519.go`):

```
PrivateKey: <base64.RawURLEncoding>
Password (PublicKey): <base64.RawURLEncoding>
Hash32: <base64.RawURLEncoding>
```

То есть «публичный ключ» в терминологии Reality теперь называется `password`
(в JSON клиента — `realitySettings.password`, в ссылке — параметр `pbk`).
`Hash32` — blake3 от публичного ключа, для панели не нужен.

### 2.2. Серверный inbound (Reality)

Обязательные поля `realitySettings` на сервере: `target` (ранее `dest`), `serverNames`,
`privateKey`, `shortIds`. Необязательные: `xver`, `maxTimeDiff`, `minClientVer/maxClientVer`,
`mldsa65Seed` (пост-квантовая подпись), `limitFallback*`.

Важные факты:
- Reality работает только с транспортами `RAW` (tcp), `XHTTP`, `gRPC`. Для нашей задачи — `RAW`.
- Трафик, не прошедший аутентификацию, **проксируется на `target`** — это и есть маскировка;
  поэтому `target` должен быть «обычным» сайтом, а не CDN-адресом, иначе сервер станет
  открытым форвардером (в документации прямо предупреждают).
- `serverNames` должен соответствовать SAN сертификата `target`, поддерживается пустая строка
  (тогда клиент подставляет IP-заглушку) — нам это не нужно.
- VLESS: поле `settings.decryption` **обязательно**; для отключения VLESS Encryption — `"none"`.
  В `users[]` для Vision указывается `flow: "xtls-rprx-vision"`.

### 2.3. Требования к «маскирующему» сайту (target)

Нужны: TLS 1.3, HTTP/2 (ALPN `h2`), X25519, отсутствие привязки к CDN, стабильность и
«непопулярность» для сканеров. Проверка на узле: `xray tls ping <host>` (встроенная команда,
показывает поддержку TLS 1.3 / h2 / пост-квантового обмена).

**Решение:** кандидатов проверяет агент входного узла (у него правильная сетевая позиция),
результат возвращается в панель; список кандидатов хранится в панели как рекомендации.

### 2.4. Клиентская ссылка

Стандартный формат, используемый клиентами (v2rayN, Hiddify, sing-box, Streisand):

```
vless://<uuid>@<host>:<port>?type=tcp&security=reality&encryption=none
  &pbk=<Password(PublicKey)>&fp=chrome&sni=<serverName>&sid=<shortId>
  &spx=%2F&flow=xtls-rprx-vision#<метка>
```

`pbk` = публичный ключ (`Password`), `sid` = shortId, `fp` = отпечаток ClientHello,
`spx` = spiderX. **TODO этапа 3:** сверить с реальным клиентом, который будет использоваться
(в частности, приложение Amnezia импортирует Xray-конфиг как JSON, а не как ссылку —
см. §2.5).

### 2.5. Импорт в приложение Amnezia

`ImportController` приложения распознаёт: `vpn://…`, `[Interface]/[Peer]`, JSON с ключами
`inbounds`/`outbounds` (то есть полноценный конфиг Xray), OpenVPN (`client`, `dev tun`).
Ссылку `vless://` оно не разбирает — её понимают другие клиенты (v2rayNG, Hiddify, sing-box,
Streisand, NekoBox).

**Вывод для UX:** для Xray-профиля отдаём три вещи: JSON-конфиг (для Amnezia), `vless://`
ссылку + QR (для остальных клиентов).

### 2.6. Статистика и маршрутизация

- Статистика по пользователям: API `stats`/`statsquery` + `policy.system.statsInboundUplink/
  Downlink` и `statsUserUplink/Downlink`, теги `user>>>email>>>traffic>>>uplink|downlink`
  (email пира = идентификатор клиента). Нужен `api` inbound на loopback + `stats {}` + `policy`.
- Маршрутизация: `routing.rules[].domain` (`geosite:…`, `ext:geosite.dat:…`), `.ip`
  (`geoip:…`, CIDR), `port`, `network`, `outboundTag`, `domainStrategy` (`AsIs` |
  `IPIfNonMatch` | `IPOnDemand`), `sniffing` + `routeOnly` для определения домена по SNI.
- DNS-модуль Xray (`dns` + `routing` + `queryStrategy`) позволяет не выпускать DNS мимо
  выбранного маршрута — это закрывает требование §8.3 ТЗ для Xray-клиентов.

---

## 3. TrustTunnel

- Сервер (endpoint): **TrustTunnel/TrustTunnel**, Apache-2.0, релиз **v1.3.1** (19.11.2026),
  Rust. Ранее разработан AdGuard.
- Клиент: **TrustTunnel/TrustTunnelClient**, Apache-2.0, релиз **v1.3.0** (19.11.2026),
  C++/Rust, CLI + библиотеки; есть Flutter-GUI для iOS/Android.
- Протокол маскируется под HTTPS (HTTP/1.1, HTTP/2, QUIC/HTTP3), туннелирует TCP, UDP, ICMP.

### 3.1. Конфигурация сервера (подтверждено CONFIGURATION.md)

Четыре TOML-файла:

| Файл | Содержимое |
|---|---|
| `vpn.toml` | `listen_address`, таймауты, `credentials_file`, `rules_file`, `[listen_protocols.http1/http2/quic]`, `[forward_protocol.direct|socks5]`, `[reverse_proxy]`, `[icmp]`, `[metrics]`, `[subscription]` |
| `hosts.toml` | `[[main_hosts]]`, `[[ping_hosts]]`, `[[speedtest_hosts]]`, `[[reverse_proxy_hosts]]`, `[[subscription_hosts]]` — у каждого `hostname`, `cert_chain_path`, `private_key_path` |
| `credentials.toml` | `[[client]] username/password` |
| `rules.toml` | `[[rule]] cidr / client_random_prefix / client_random_auth_key / action` |

Существенные детали:
- `listen_address` — адрес внутри контейнера; при маппинге `443:8443` писать `0.0.0.0:8443`.
- TLS-хост обязателен и матчится по SNI. **Домена нет** — значит в `hostname` пишем IP-адрес
  сервера, а сертификат выпускаем с IP в SAN. Это рабочий сценарий: официальный setup-wizard
  умеет `--cert-type provided` (свои файлы) и `self-signed`; сертификат самоподписи
  автоматически встраивается в экспорт конфигурации клиента.
- `[metrics]` — Prometheus-эндпоинт, `per_client_metrics = true` даёт серии по
  аутентифицированному пользователю и `/clients`. **Это готовый источник статистики звена.**
- `SIGHUP` перезагружает `hosts.toml` и `[subscription]` без рестарта.
- `[subscription]` — раздача персонального JSON-конфига по HTTPS Basic Auth (нам не нужна в v1,
  но полезна как «ссылка на подписку»; можно рассмотреть позже).

### 3.2. Клиент (подтверждено README TrustTunnelClient)

TOML-конфиг, ключевые блоки:

| Ключ | Значение по умолчанию | Комментарий |
|---|---|---|
| `vpn_mode` | `general` | `general` — всё в туннель, `selective` — только `exclusions` |
| `killswitch_enabled` | `true` | блокировка трафика при обрыве |
| `[endpoint] hostname/addresses/username/password` | — | `addresses` — массив `ip:port`, клиент выбирает лучший |
| `[endpoint] certificate` | `null` | **PEM сертификата сервера** — сюда кладём наш самоподписанный |
| `[endpoint] skip_verification` | `false` | не используем никогда |
| `[endpoint] upstream_protocol` | `http2` | или `http3` |
| `[endpoint] tls_profile` | `chrome` | маскировка ClientHello |
| `[endpoint] dns_upstreams` | `[]` | резолверы для трафика через туннель |
| `[listener.tun]` | MTU 1350, `included_routes ["0.0.0.0/0","2000::/3"]`, table 880 | системный туннель, требует `/dev/net/tun` + `NET_ADMIN` |
| `[listener.socks] address` | `127.0.0.1:1080` | SOCKS5-прокси, опционально с логином/паролем |
| `exclusions` | `[]` | домены, IP, CIDR, `*:port` — используется совместно с `vpn_mode` |

**Вывод:** для нашей задачи (звено H→B) есть два режима, оба подтверждены:
1. **SOCKS** — TT-клиент отдаёт локальный SOCKS5; Xray на H направляет в него заблокированное.
   Не требует TUN и прав на маршруты, самый простой и предсказуемый вариант.
2. **TUN** — TT-клиент поднимает интерфейс и таблицу 880; нужен для AmneziaWG-клиентов,
   чей трафик маршрутизируется на уровне ядра.

Оба режима должны работать одновременно (разные listener'ы в одном процессе) — проверить
на этапе 4 (**TODO**).

### 3.3. Экспорт клиентской конфигурации

`trusttunnel_endpoint vpn.toml hosts.toml -c <user> -a <addr> [--format toml|deeplink]`
— генерирует либо TOML для CLI-клиента, либо `tt://?…` deep-link для мобильных приложений и QR.
Самоподписанный сертификат попадает и в TOML (`certificate`), и в deep-link.
Флаги: `--dns-upstream`, `--name`, `--tls-profile`, `--client-random-prefix`/`--client-random-auth-key`
(доп. маскировка ClientHello, требует соответствующего правила в `rules.toml`).

### 3.4. Docker

- **Сервер:** официальный образ `trusttunnel/trusttunnel-endpoint` (Docker Hub, amd64+arm64),
  но в нём только `v1.0.33` и `latest`, тогда как актуальный релиз — **v1.3.1**. Плюс
  `Dockerfile.prebuilt` в upstream качает бинарник из GitHub-релиза и проверяет, что в архиве
  нет отдельного setup-wizard.
- **Клиент:** официального образа нет; `Dockerfile` есть только в integration-tests.
- **Подпись:** релизы подписаны GPG (ключ `28645AC9 776EC4C0 BCE2AFC 0FE641E7 235E2EC6`,
  `devteam@adguard.com`), есть `VERIFY_RELEASES.md`.

**Решение:** собираем оба образа сами из подписанных релизов закреплённых версий
(`tt-endpoint v1.3.1`, `tt-client v1.3.0`), с проверкой sha256/minisign-подписи на этапе сборки;
официальный образ — только запасной вариант. См. ADR-006.

---

## 4. Проверка остальных утверждений ТЗ

| Утверждение ТЗ | Проверка |
|---|---|
| «Reality не требует домена» | Верно: `target` — чужой сайт, SNI = его имя, сертификата у нас нет вовсе |
| «AmneziaWG: параметры генерирует панель, должны совпадать» | Верно; часть параметров client-side и совпадать не обязана (§1.2) |
| «TrustTunnel: конфиги `vpn.toml`, `hosts.toml`, `credentials.toml`, `rules.toml`» | Подтверждено дословно |
| «TrustTunnel: ссылка `tt://`» | Подтверждено: `tt://?…` (deep-link, версия формата 2 с подпиской) |
| «SOCKS-режим клиента TrustTunnel» | Подтверждено (`[listener.socks]`) |
| «Сертификат с IP в SAN, самоподписанный» | Поддерживается и встраивается в клиентский конфиг автоматически |
| «Готовых официальных Docker-образов может не быть» | Для сервера есть, но устаревший; для клиента нет |
| «Docker-сокет у агента — риск» | Подтверждено, см. §6 |

---

## 5. Источники списков маршрутизации

Проверено 29.11.2026 (дата последнего коммита/релиза, лицензия, формат):

| Источник | Что даёт | Формат | Обновление | Лицензия |
|---|---|---|---|---|
| `runetfreedom/russia-v2ray-rules-dat` | то, что заблокировано в РФ: домены и IP (сборка из реестра РКН + сообществ) | `geosite.dat` (~90 МБ), `geoip.dat` (~18 МБ), `.sha256sum` | ежедневно (релиз 29.11.2026) | GPL-3.0 (данные — из публичных реестров) |
| `Loyalsoldier/v2ray-rules-dat` | усиленные `geoip.dat`/`geosite.dat`, списки `direct/proxy/reject`, TLD-списки | `.dat`, `.txt` | ежедневно | GPL-3.0 |
| `1andrevich/Re-filter-lists` | компактный список заблокированного в РФ (`refilter_domains`, `refilter_ipsum`) | `geoip.dat` (253 КБ), `geosite.dat` (1.7 МБ), `*.lst`, sing-box `.srs` | по коммитам (25.11.2026) | MIT |
| `v2fly/geoip` | канонический `geoip.dat` с `ru` | `.dat` | регулярно | CC-BY-SA-4.0 |
| `v2fly/domain-list-community` | канонический `geosite.dat` (`category-ads-all`, `geolocation-ru` и т. д.) | списки доменов | ежедневно | MIT |

**Выбор (ADR-012):**
- Режим «Только заблокированное» → `runetfreedom` (полнота) с резервом `1andrevich` (компактность).
- Режим «Россия напрямую» → `geoip:ru` из `v2fly/geoip` + `geosite:geolocation-ru` и `.ru/.рф`
  из `v2fly/domain-list-community`; ручные исключения — из панели.
- Все загрузки — по HTTPS с проверкой sha256 и контрольной суммой, сохранённой при последней
  успешной загрузке; при неудаче остаётся предыдущая версия (требование §8.2 ТЗ).
- Лицензии: GPL-3.0 у части наборов относится к репозиториям-скриптам; сами списки — данные.
  Использование не создаёт производной работы, но attribution в документации обязателен.

---

## 6. Риски, обнаруженные при проверке

1. **Домен отсутствует у TrustTunnel-сервера.** SNI обязателен, значит `hostname` в `hosts.toml`
   = IP. Клиенты (Flutter-приложение, Keenetic) обычно ожидают домен; для CLI-клиента и для
   звена H→B это работает (проверить на этапе 4 — **TODO**). Если нет — вариант: локальная
   запись в `hosts` + самоподписанный сертификат с DNS-именем вида `b.vpn.internal`,
   и `hostname` в клиенте = это имя.
2. **Официальный Docker-образ TrustTunnel устарел** (v1.0.33 против v1.3.1) — фиксируем версию
   сборкой своего образа.
3. **Версии endpoint/client расходятся** (1.3.1 / 1.3.0) — совместимость протокола в пределах
   минорной версии надо проверить (этап 4); панель хранит «пару проверенных версий».
4. **AWG 3.x против старых клиентов**: расширенные параметры ломают старые приложения и
   сторонние клиенты (Keenetic, роутеры). Нужен профиль совместимости.
5. **Маршрутизация AmneziaWG только по IP.** Ядро не умеет матчить домены; `.ru`/списки доменов
   требуют наполнения nftables-сетов через DNS (`dnsmasq --nftset`) — тогда работает лишь то,
   что резолвилось через наш DNS. Прямые обращения по IP к домену, которого нет в списках,
   уйдут не туда. Ограничение документируется в интерфейсе (см. §8.3 ТЗ и ADR-011).
6. **Docker-сокет агента** = root на хосте. Минимизация: отдельный пользователь, read-only
   монтирование конфигов, `no-new-privileges`, только нужные API-вызовы, белый список операций
   в самом агенте.
7. **Data plane требует host network** (см. ADR-007): политическая маршрутизация и NAT
   применяются в netns хоста, иначе пакеты клиентов не попадут в таблицы маршрутов. Следствие:
   порты контейнеров = порты хоста, порт-аллокатор обязателен.
8. **Часовые пояса и время**: Reality чувствителен к `maxTimeDiff`, TOTP — к дрейфу времени.
   Агент проверяет `timedatectl`/chrony и сообщает смещение.
9. **Xray: `decryption` обязателен** — старые примеры конфигов без него не запустятся на 26.x.
10. **`pbk` в ссылке** — параметр называется `pbk`, а поле в JSON — `password`; легко перепутать
    местами ключи (в `xray x25519` публичный ключ теперь подписан как `Password (PublicKey)`).

---

## 7. Что проверить на живом стенде (вход в этапы 2–4)

- [ ] `amneziawg-go` + `awg-quick` в контейнере: поднятие интерфейса, `awg show dump`, реальный клиент Amnezia 5.1.x подключается с профилем «совместимость» и «AWG3».
- [ ] Импорт `.conf` и `vpn://` в приложении Amnezia; сканирование QR-кода из панели в приложении Amnezia.
- [ ] TrustTunnel: сертификат с IP в SAN, `hostname` = IP; одновременно `[listener.socks]` и `[listener.tun]`; метрики на `127.0.0.1:1987`.
- [ ] Совместимость endpoint v1.3.1 ↔ client v1.3.0.
- [ ] Политическая маршрутизация на H: `ip rule` + таблицы + nftables sets, поведение при обрыве TT-клиента.
- [ ] MTU: 1280/1350 на вложенных туннелях, `MSS clamping`.

---

## 8. Первоисточники

AmneziaWG:
- https://github.com/amnezia-vpn/amneziawg-go (README: параметры, теги `v3.1.20261116`)
- https://github.com/amnezia-vpn/amneziawg-tools (тег `v3.1.20260812`)
- https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
- https://github.com/amnezia-vpn/amnezia-client — `client/server_scripts/awg/template.conf`,
  `client/server_scripts/awg_legacy/template.conf`, `client/core/controllers/selfhosted/importController.cpp`,
  релиз `5.1.1.10`

Xray:
- https://github.com/XTLS/Xray-core (релиз `v26.11.9`; `main/commands/all/curve25519.go`)
- https://github.com/XTLS/Xray-docs-next — `docs/en/config/transports/reality.md`,
  `docs/en/config/routing.md`, `docs/en/config/inbounds/vless.md`, `docs/en/document/command.md`

TrustTunnel:
- https://github.com/TrustTunnel/TrustTunnel (релиз `v1.3.1`; `README.md`, `CONFIGURATION.md`,
  `Dockerfile`, `Dockerfile.prebuilt`, `docker-compose.yml`, `docker-entrypoint.sh`,
  `.github/workflows/deploy-dockerhub.yml`, `VERIFY_RELEASES.md`)
- https://github.com/TrustTunnel/TrustTunnelClient (релиз `v1.3.0`; `trusttunnel/README.md`)
- https://hub.docker.com/r/trusttunnel/trusttunnel-endpoint (теги `latest`, `v1.0.33`)

Списки:
- https://github.com/runetfreedom/russia-v2ray-rules-dat
- https://github.com/Loyalsoldier/v2ray-rules-dat
- https://github.com/1andrevich/Re-filter-lists
- https://github.com/v2fly/geoip , https://github.com/v2fly/domain-list-community

Инструменты:
- Go 1.27.4 (go.dev/dl), Node.js LTS, Docker Engine — требования этапа 1.
