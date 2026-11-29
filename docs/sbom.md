# Состав зависимостей (SBOM, упрощённый)

Снимок на 30.11.2026. Полные списки: `go list -m all`, `npm ls --all`.

## Панель и агент (Go 1.27.4)

### Прямые зависимости

| Модуль | Версия | Лицензия | Назначение |
|---|---|---|---|
| `modernc.org/sqlite` | v1.63.0 | BSD-3-Clause | SQLite без cgo |
| `golang.org/x/crypto` | v0.59.0 | BSD-3-Clause | Argon2id, curve25519, SSH |
| `github.com/coder/websocket` | v1.8.15 | ISC | канал агент↔панель |
| `github.com/miekg/dns` | v1.1.73 | BSD-3-Clause | DNS-прокси на узле |
| `github.com/skip2/go-qrcode` | v0.0.0-20200617195104 | MIT | QR клиентских конфигураций |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | unix-вызовы (statfs, uname) |
| `golang.org/x/net` | v0.63.0 | BSD-3-Clause | SOCKS5 для DoH через цепочку |

### Транзитивные

`modernc.org/libc`, `modernc.org/memory`, `modernc.org/mathutil`,
`github.com/dustin/go-humanize`, `github.com/google/uuid`,
`github.com/remyoudompheng/bigfft`, `github.com/ncruces/go-strftime`,
`github.com/mattn/go-isatty`, `github.com/hashicorp/golang-lru/v2`,
`golang.org/x/text`, `golang.org/x/sync`, `golang.org/x/mod`, `golang.org/x/tools`,
`golang.org/x/term`, `github.com/google/pprof`.

## Веб-интерфейс (Node 22)

| Пакет | Версия | Лицензия |
|---|---|---|
| `react` / `react-dom` | 19.1.x | MIT |
| `vite` | 7.x | MIT |
| `typescript` | 5.9.x | Apache-2.0 |
| `@vitejs/plugin-react` | 4.7.x | MIT |
| `@types/react`, `@types/react-dom` | 19.x | MIT |

## Образы и внешние компоненты

| Компонент | Версия | Лицензия | Как получен |
|---|---|---|---|
| AmneziaWG (go + tools) | v3.1.20261116 / v3.1.20260812 | MIT / GPL-2.0 | сборка из исходников на узле |
| TrustTunnel endpoint | v1.3.1 | Apache-2.0 | подписанный релиз, SHA-256 закреплён |
| TrustTunnel client | v1.3.0 | Apache-2.0 | подписанный релиз, SHA-256 закреплён |
| Debian slim (база образов) | trixie / bookworm | разные (DFSG) | Docker Hub |
| Go builder | 1.27 | BSD-3-Clause | Docker Hub |
| Node builder | 22 | MIT | Docker Hub |

## Списки маршрутизации (данные)

| Источник | Лицензия | Размер |
|---|---|---|
| `ipverse/rir-ip` (RU) | MIT | 8 690 подсетей |
| `1andrevich/Re-filter-lists` домены | MIT | 60 000 доменов |
| `1andrevich/Re-filter-lists` IP | MIT | 27 526 подсетей |

## Воспроизводимость

- Go: `go.sum` фиксирует хеши всех модулей; сборка `CGO_ENABLED=0`, `-trimpath`.
- Node: `package-lock.json`, `npm ci`.
- Образы: версии в тегах, SHA-256 для релизов TrustTunnel, теги исходников AmneziaWG.
- Версия панели подставляется в бинарник через `-ldflags` и видна в интерфейсе и `/api/health`.
