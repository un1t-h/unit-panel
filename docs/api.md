# API панели

Все административные запросы — с cookie сессии (`vp_session`) и заголовком
`X-CSRF-Token` (значение из `GET /api/me`). Ошибки — JSON `{code, message}`.
Машинный контракт: [`openapi.yaml`](openapi.yaml).

## Служебное

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/health` | состояние процесса (без авторизации) |
| GET | `/api/setup/status` | нужна ли первичная настройка |
| POST | `/api/setup/begin` | шаг 1: токен + логин/пароль → секрет TOTP |
| POST | `/api/setup/complete` | шаг 2: код TOTP → администратор и коды восстановления |
| POST | `/api/login` | вход: `{username, password, code}` или `{recovery_code}` |
| POST | `/api/logout` | выход |
| GET | `/api/me` | профиль, CSRF, срок сессии, остаток кодов |

## Аккаунт и доступ

| Метод | Путь | Описание |
|---|---|---|
| POST | `/api/me/password` | смена пароля (текущий + новый) |
| POST | `/api/me/totp/rotate` | перевыпуск TOTP (пароль + код) |
| GET | `/api/me/sessions` | активные сессии |
| DELETE | `/api/me/sessions/{id}` | завершить сессию |
| POST | `/api/me/sessions/revoke-others` | завершить остальные |
| GET | `/api/access` | адрес, режим TLS, предупреждения |
| PUT | `/api/access` | смена адреса/HTTPS (публичный адрес требует HTTPS и подтверждения) |
| GET | `/api/audit` | журнал аудита (limit, offset) |
| GET | `/api/events` | события |
| GET | `/api/system` | версия, режим, схема БД, uptime |

## Узлы

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/nodes` | список узлов |
| POST | `/api/nodes/probe` | проверка SSH и предпроверки (без изменений) |
| POST | `/api/nodes` | создать узел и запустить установку → `job_id` |
| GET | `/api/nodes/{id}` | узел + журнал последней установки |
| DELETE | `/api/nodes/{id}?confirm_name=` | удалить узел из панели |
| GET | `/api/nodes/{id}/status` | свежий статус от агента |
| GET | `/api/nodes/{id}/logs?container=&lines=` | логи контейнера |
| GET | `/api/nodes/{id}/services` | сервисы и последняя ревизия |
| POST | `/api/nodes/{id}/apply` | применить ревизию |
| POST | `/api/nodes/{id}/update-agent` | обновить бинарник агента |
| GET | `/api/nodes/{id}/awg-dump` | сырой `awg show dump` (диагностика) |
| GET | `/api/jobs/{id}` | состояние фоновой задачи и журнал |

## Клиенты и профили

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/clients` | клиенты с профилями и трафиком |
| POST | `/api/clients` | `{name, notes, node_id, obfuscation}` |
| GET | `/api/clients/{id}` | клиент с профилями |
| POST | `/api/clients/{id}/enable` | `{enabled}` |
| DELETE | `/api/clients/{id}?confirm_name=` | удалить клиента |
| POST | `/api/clients/{id}/profiles` | добавить профиль на другой узел |
| POST | `/api/profiles/{id}/revoke` | отозвать профиль |
| GET | `/api/profiles/{id}/config` | `.conf` |
| GET | `/api/profiles/{id}/qr.png` | QR-код (PNG) |
| POST | `/api/profiles/{id}/share` | `{ttl_minutes, max_uses}` → `{path, expires_at}` |

## Топология и маршрутизация

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/topology` | узлы, звенья, цепочки |
| GET | `/api/links` | звенья |
| POST | `/api/links` | `{name, entry_node_id, exit_node_id, port, listen_mode, allow_private}` |
| DELETE | `/api/links/{id}` | удалить звено |
| POST | `/api/chains` | `{name, entry_node_id, exit_node_id, link_ids, mode, on_failure}` |
| PATCH | `/api/chains/{id}` | `{mode, on_failure}` |
| DELETE | `/api/chains/{id}` | удалить цепочку |
| GET | `/api/routing` | режимы, списки, правила |
| GET | `/api/routing/plan?query=` | пробник «куда пойдёт» |
| POST | `/api/rules` | `{action, kind, value, note}` |
| DELETE | `/api/rules/{id}` | удалить правило |
| POST | `/api/lists/refresh` | обновить списки |

## Статистика

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/stats/series?from&to&scope&ids&step` | ряды по клиентам/узлам |
| GET | `/api/stats/top?from&to&scope&limit` | топ по трафику |
| GET | `/api/stats/status` | подключения и трафик за сутки |

## Резервные копии и перенос

| Метод | Путь | Описание |
|---|---|---|
| GET | `/api/backups` | список копий и расписание |
| POST | `/api/backups` | `{password}` → файл `.vpb` |
| GET | `/api/backups/{name}` | скачать копию |
| PUT | `/api/backups/schedule` | `{enabled, interval_hours, keep, password}` |
| POST | `/api/backups/import` | multipart `file` + `password` → перезапуск |
| POST | `/api/transfer` | `{urls:[...]}` — новые адреса панели агентам |

## Служебный канал агентов (mTLS, порт 8444)

| Метод | Путь | Описание |
|---|---|---|
| POST | `/api/agent/register` | CSR + одноразовый токен → сертификат |
| POST | `/api/agent/renew` | перевыпуск по действующему сертификату |
| GET | `/api/agent/connect` | WebSocket (hello, heartbeat, события, команды) |
| GET | `/api/agent/lists/{key}?sha=` | список маршрутизации |

## Публичное

| Метод | Путь | Описание |
|---|---|---|
| GET | `/s/{token}` | страница передачи конфигурации |
| GET | `/s/{token}/config.conf` | скачивание конфигурации (с учётом лимита) |
| GET | `/s/{token}/qr.png` | QR-код |
