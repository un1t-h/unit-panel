#!/usr/bin/env bash
# Установщик панели. Поддерживает Ubuntu и Debian.
#
#   ./install.sh --listen 127.0.0.1:8443
#   ./install.sh --listen 192.168.0.10:8443 --tls auto
#
# Скрипт идемпотентен: повторный запуск обновляет compose-файл и перезапускает контейнер,
# не трогая каталог данных.
set -euo pipefail

DIR="/opt/vpnpanel"
LISTEN="auto"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE_PRESENT=0
TLS="off"
MODE="separate"
IMAGE="vpnpanel:0.1.0"
PUBLIC_ADDR=""
TLS_EXTRA=()
INSTALL_DOCKER=1
FORCE=0
ADD_TO_GROUP=1
GROUP_ADDED=0

usage() {
  cat <<'EOF'
Установка панели управления VPN-инфраструктурой.

Параметры:
  --dir PATH           каталог установки (по умолчанию /opt/vpnpanel)
  --listen auto|lan|local|ADDR:PORT
                       где слушать панель:
                         auto  — локальный адрес сервера, если он частный (по умолчанию),
                                 иначе 127.0.0.1 (доступ через SSH-туннель)
                         lan   — принудительно локальный адрес локальной сети
                         local — только 127.0.0.1 (безопасный вариант, SSH-туннель)
                         ADDR:PORT — явный адрес, например 192.168.0.10:8443
  --tls off|auto       HTTPS с самоподписанным сертификатом (по умолчанию off)
  --mode separate|node где стоит панель (по умолчанию separate)
  --image IMAGE        образ панели (по умолчанию vpnpanel:0.1.0)
  --tls-host HOST      добавить адрес или имя в сертификат панели (можно несколько
                       раз). Нужно, когда панель доступна и по IP, и по домену.
  --public-addr HOST[:PORT]
                       адрес, по которому панель видна удалённым узлам (внешний IP
                       или DDNS-имя при пробросе порта). Нужен, если панель стоит
                       в локальной сети, а узлы — в интернете. По умолчанию
                       агенты получают адрес публикации портов (локальный).
  --no-docker-install  не устанавливать Docker, только проверить наличие
  --no-group           не добавлять пользователя в группу docker
  --force              перезаписать compose-файл без предупреждения
  -h, --help           эта справка

Примеры:
  ./install.sh                                  # панель сразу доступна в локальной сети
  ./install.sh --listen local                   # только через SSH-туннель
  ./install.sh --listen 192.168.0.10:8443 --tls auto
  ./install.sh --dir /srv/vpnpanel --mode node
  ./install.sh --public-addr 203.0.113.10:8444   # проброс порта снаружи
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) DIR="$2"; shift 2 ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --tls) TLS="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    --public-addr) PUBLIC_ADDR="$2"; shift 2 ;;
    --tls-host) TLS_EXTRA+=("$2"); shift 2 ;;
    --no-docker-install) INSTALL_DOCKER=0; shift ;;
    --no-group) ADD_TO_GROUP=0; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "неизвестный параметр: $1" >&2; usage; exit 1 ;;
  esac
done

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# Определяет адрес, которым сервер смотрит в локальную сеть.
# Определяет адрес, которым сервер смотрит в локальную сеть.
#
# Порядок: сначала физические интерфейсы (без docker/tun/bridge), затем адрес-источник
# маршрута по умолчанию. Так VPN-туннель или docker0 не подменяют локальный адрес.
detect_lan_ip() {
  local ip="" iface="" fallback=""
  while read -r iface ip; do
    case "$iface" in
      docker*|br-*|veth*|virbr*|tun*|tap*|wg*|tt*|zt*|cni*|flannel*|lxcbr*|lxdbr*) continue ;;
    esac
    [[ -n "$ip" ]] || continue
    if is_private_ip "$ip"; then
      printf '%s' "$ip"
      return 0
    fi
    [[ -n "$fallback" ]] || fallback="$ip"
  done < <(ip -4 -o addr show scope global 2>/dev/null \
             | awk '{print $2, $4}' \
             | sed 's#/[0-9]*$##')

  [[ -n "$fallback" ]] && printf '%s' "$fallback" && return 0

  # Крайний случай: адрес-источник маршрута по умолчанию.
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')"
  [[ -z "$ip" ]] && ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  printf '%s' "$ip"
}

# Частный ли адрес (10/8, 172.16/12, 192.168/16).
is_private_ip() {
  local ip="$1"
  [[ "$ip" =~ ^10\. ]] && return 0
  [[ "$ip" =~ ^192\.168\. ]] && return 0
  [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
  return 1
}

# Приводит --listen к виду host:port.
resolve_listen() {
  local port="8443"
  case "$LISTEN" in
    auto)
      local ip; ip="$(detect_lan_ip)"
      if [[ -n "$ip" ]] && is_private_ip "$ip"; then
        LISTEN="$ip:$port"
      else
        LISTEN="127.0.0.1:$port"
      fi
      ;;
    lan|local-network)
      local ip; ip="$(detect_lan_ip)"
      [[ -n "$ip" ]] || die "не удалось определить адрес локальной сети — укажите --listen ADDR:PORT"
      is_private_ip "$ip" || warn "определённый адрес $ip не является частным — проверьте --listen"
      LISTEN="$ip:$port"
      ;;
    local|localhost|loopback)
      LISTEN="127.0.0.1:$port"
      ;;
    *)
      [[ "$LISTEN" == *:* ]] || LISTEN="$LISTEN:$port"
      ;;
  esac
}

[[ $EUID -eq 0 ]] || die "запустите от root: sudo ./install.sh"

# Кто именно запустил установку: этого пользователя добавим в группу docker,
# чтобы он мог работать с панелью без sudo.
TARGET_USER="${SUDO_USER:-}"
if [[ -z "$TARGET_USER" && "${USER:-}" != "root" ]]; then
  TARGET_USER="${USER:-}"
fi

if [[ ! -r /etc/os-release ]]; then
  die "не удалось определить ОС (нет /etc/os-release)"
fi
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) die "поддерживаются Ubuntu и Debian, обнаружено: ${ID:-неизвестно}" ;;
esac
CODENAME="${VERSION_CODENAME:-}"
[[ -n "$CODENAME" ]] || die "не удалось определить кодовое имя релиза"

case "$TLS" in off|auto) ;; *) die "--tls: допустимо off или auto" ;; esac
case "$MODE" in separate|node) ;; *) die "--mode: допустимо separate или node" ;; esac
resolve_listen

# Адрес публикации нужен и для compose, и для итогового вывода.
HOST="${LISTEN%:*}"
PORT="${LISTEN##*:}"

# Публичный адрес (проброс порта/DDNS): агенты удалённых узлов пойдут по нему,
# и он же должен попасть в сертификат панели.
PUBLIC_HOST=""
TLS_HOSTS="${HOST}"
if [[ -n "$PUBLIC_ADDR" ]]; then
  if [[ "$PUBLIC_ADDR" =~ ^\[(.+)\](:[0-9]+)?$ ]]; then
    PUBLIC_HOST="${BASH_REMATCH[1]}"
    [[ -n "${BASH_REMATCH[2]}" ]] || PUBLIC_ADDR="[${PUBLIC_HOST}]:8444"
  elif [[ "$PUBLIC_ADDR" == *:* ]]; then
    PUBLIC_HOST="${PUBLIC_ADDR%%:*}"
  else
    PUBLIC_HOST="$PUBLIC_ADDR"
    PUBLIC_ADDR="${PUBLIC_ADDR}:8444"
  fi
  [[ "$PUBLIC_HOST" == "$HOST" ]] || TLS_HOSTS="${TLS_HOSTS} ${PUBLIC_HOST}"
fi
# Явно перечисленные адреса: панель остаётся доступной и по ним (например,
# агенты, которые ещё не переехали на домен).
for extra in "${TLS_EXTRA[@]:-}"; do
  [[ -n "$extra" ]] || continue
  case " $TLS_HOSTS " in
    *" $extra "*) ;;
    *) TLS_HOSTS="${TLS_HOSTS} ${extra}" ;;
  esac
done

# Публикация портов. Для частного адреса публикуем на всех интерфейсах: при
# загрузке Docker может подняться раньше, чем интерфейс получит IP, и тогда
# привязка к конкретному адресу не даёт контейнеру стартовать (exit 128).
PUBLISH="$HOST"
case "$HOST" in
  0.0.0.0|"::"|localhost|127.0.0.1) ;;
  10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) PUBLISH="0.0.0.0" ;;
esac

have_docker() { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }

install_docker() {
  log "Docker не найден, устанавливаю из официального репозитория"
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg >/dev/null
  install -m 0755 -d /etc/apt/keyrings
  if [[ ! -s /etc/apt/keyrings/docker.asc ]]; then
    curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
  fi
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker >/dev/null 2>&1 || true
}

# Готовит образ панели: локальный — использует, отсутствующий — собирает
# из исходников репозитория, иначе пробует скачать из реестра.
prepare_image() {
  local commit have_commit
  commit="$(git -C "$SRC_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  have_commit="$(docker image inspect -f '{{ index .Config.Labels "vpnpanel.commit" }}' "$IMAGE" 2>/dev/null || true)"

  if [[ -n "$have_commit" && "$have_commit" == "$commit" ]]; then
    log "Образ $IMAGE уже собран из этого коммита"
    IMAGE_PRESENT=1
    return
  fi
  if [[ "$IMAGE" == vpnpanel:* && -f "$SRC_DIR/Dockerfile" && -f "$SRC_DIR/go.mod" ]]; then
    local version="${IMAGE##*:}"
    log "Собираю образ $IMAGE из исходников (первый раз 2–5 минут, скачиваются базовые образы)"
    docker build -t "$IMAGE" \
      --label "vpnpanel.commit=$commit" \
      --build-arg "VERSION=$version" \
      --build-arg "COMMIT=$commit" "$SRC_DIR" \
      || die "не удалось собрать образ. Проверьте вручную: cd $SRC_DIR && docker build -t $IMAGE ."
    IMAGE_PRESENT=1
    return
  fi
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    log "Использую локальный образ $IMAGE"
    IMAGE_PRESENT=1
    return
  fi
  log "Скачиваю образ $IMAGE из реестра"
  docker pull "$IMAGE" >/dev/null 2>&1 || die "образ $IMAGE недоступен: соберите его (make image) или укажите --image <реестр/образ:тег>"
  IMAGE_PRESENT=1
}

if command -v docker >/dev/null 2>&1; then
  log "Docker уже установлен: $(docker --version)"
  systemctl is-active --quiet docker || systemctl start docker
else
  [[ $INSTALL_DOCKER -eq 1 ]] || die "Docker не установлен, а --no-docker-install задан"
  install_docker
fi

# Compose удобнее, но на части серверов его нет (например, docker.io из репозитория
# дистрибутива). Тогда панель запускается обычным `docker run` с теми же параметрами.
if [[ $ADD_TO_GROUP -eq 1 && -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
  if id -nG "$TARGET_USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    log "Пользователь $TARGET_USER уже в группе docker"
  else
    if usermod -aG docker "$TARGET_USER" 2>/dev/null; then
      GROUP_ADDED=1
      log "Пользователь $TARGET_USER добавлен в группу docker"
    else
      warn "не удалось добавить $TARGET_USER в группу docker — используйте sudo docker ..."
    fi
  fi
fi

HAVE_COMPOSE=0
if docker compose version >/dev/null 2>&1; then
  HAVE_COMPOSE=1
else
  warn "плагин docker compose не найден — запускаю панель через docker run"
fi

prepare_image

log "Каталог установки: $DIR"
mkdir -p "$DIR/data"
chmod 700 "$DIR/data"

if [[ ! -f "$DIR/data/master.key" ]]; then
  log "Генерирую мастер-ключ"
  umask 077
  head -c 32 /dev/urandom | base64 | tr -d '\n' > "$DIR/data/master.key"
  echo >> "$DIR/data/master.key"
  umask 022
fi
chmod 600 "$DIR/data/master.key"
# Контейнер работает от непривилегированного пользователя 10001.
chown -R 10001:10001 "$DIR/data"

COMPOSE_FILE="$DIR/docker-compose.yml"
if [[ -f "$COMPOSE_FILE" && $FORCE -eq 0 ]]; then
  warn "compose-файл существует, обновляю его (каталог данных не затрагивается)"
fi

cat > "$COMPOSE_FILE" <<YAML
# Сгенерировано install.sh $(date -u +%Y-%m-%dT%H:%M:%SZ)
services:
  panel:
    image: ${IMAGE}
    container_name: vpnpanel
    restart: unless-stopped
    ports:
      - "${PUBLISH}:${PORT}:8443"
      - "${PUBLISH}:8444:8444"
    user: "10001:10001"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    environment:
      VPNPANEL_DATA_DIR: /data
      VPNPANEL_LISTEN: "0.0.0.0:8443"
      VPNPANEL_PUBLISHED: "${LISTEN}"
      VPNPANEL_TLS_HOSTS: "${TLS_HOSTS}"
      VPNPANEL_PUBLIC_ADDR: "${PUBLIC_ADDR}"
      VPNPANEL_TLS: "${TLS}"
      VPNPANEL_MODE: "${MODE}"
      VPNPANEL_LOG_LEVEL: info
    volumes:
      - ${DIR}/data:/data
    tmpfs:
      - /tmp:size=16m
YAML
# compose-файл не содержит секретов (они в data/), поэтому он читаем для всех:
# иначе `docker compose` от пользователя из группы docker не сможет его открыть.
chmod 644 "$COMPOSE_FILE"

# Скрипт запуска: одинаковый для обоих способов, чтобы обновление было простым.
cat > "$DIR/run.sh" <<RUNEOF
#!/bin/sh
# Запуск панели без compose. Параметры совпадают с docker-compose.yml.
set -e
docker rm -f vpnpanel >/dev/null 2>&1 || true
exec docker run -d --name vpnpanel --restart unless-stopped \\
  -p ${PUBLISH}:${PORT}:8443 -p ${PUBLISH}:8444:8444 \\
  --user 10001:10001 --read-only \\
  --security-opt no-new-privileges --cap-drop ALL \\
  -e VPNPANEL_DATA_DIR=/data \\
  -e VPNPANEL_LISTEN=0.0.0.0:8443 \\
  -e VPNPANEL_PUBLISHED=${LISTEN} \\
  -e VPNPANEL_TLS_HOSTS="${TLS_HOSTS}" \\
  -e VPNPANEL_PUBLIC_ADDR=${PUBLIC_ADDR} \\
  -e VPNPANEL_TLS=${TLS} \\
  -e VPNPANEL_MODE=${MODE} \\
  -e VPNPANEL_LOG_LEVEL=info \\
  -v ${DIR}/data:/data \\
  --tmpfs /tmp:size=16m \\
  ${IMAGE}
RUNEOF
chmod 755 "$DIR/run.sh"

log "Запускаю панель"
cd "$DIR"
if [[ $HAVE_COMPOSE -eq 1 ]]; then
  # Контейнер мог быть создан другим способом (docker run) или с прежней сетью —
  # убираем его, чтобы compose создал свой без конфликта имён.
  docker rm -f vpnpanel >/dev/null 2>&1 || true
  docker compose up -d
else
  "$DIR/run.sh" >/dev/null
fi

log "Ожидаю готовность"
READY=0
for _ in $(seq 1 40); do
  status="$(docker inspect -f '{{.State.Health.Status}}' vpnpanel 2>/dev/null || echo none)"
  if [[ "$status" == "healthy" ]]; then
    READY=1
    break
  fi
  if [[ "$status" == "none" ]]; then
    # Образ без HEALTHCHECK: проверяем, что контейнер хотя бы работает.
    if [[ "$(docker inspect -f '{{.State.Running}}' vpnpanel 2>/dev/null)" == "true" ]]; then
      READY=1
    fi
  fi
  sleep 1
done
if [[ $READY -eq 0 ]]; then
  warn "панель не сообщает о готовности — журнал:"
  docker logs --tail 20 vpnpanel 2>&1 | sed 's/^/    /' || true
else
  log "Панель отвечает"
fi

TOKEN_FILE="$DIR/data/setup-token"
TOKEN=""
if [[ -f "$TOKEN_FILE" ]]; then
  TOKEN="$(tr -d '\n' < "$TOKEN_FILE")"
fi

SUDO_PREFIX=""
if [[ $GROUP_ADDED -eq 1 ]]; then
  SUDO_PREFIX="sudo "
fi
if [[ $HAVE_COMPOSE -eq 1 ]]; then
  DOCKER_CMD="${SUDO_PREFIX}docker compose"
  DOCKER_HINT="docker compose доступен"
else
  DOCKER_CMD="${SUDO_PREFIX}docker"
  DOCKER_HINT="compose не установлен, панель управляется через docker run"
fi
if [[ $GROUP_ADDED -eq 1 ]]; then
  DOCKER_HINT="после перелогина sudo не понадобится"
fi

HOST_IS_LOCAL=0
[[ "$HOST" == "127.0.0.1" || "$HOST" == "localhost" ]] && HOST_IS_LOCAL=1
PORT="${LISTEN##*:}"
SCHEME="http"
[[ "$TLS" == "auto" ]] && SCHEME="https"
[[ "$HOST" == "0.0.0.0" || "$HOST" == "::" ]] && SHOW_HOST="<адрес-сервера>"
[[ "$HOST" != "0.0.0.0" && "$HOST" != "::" ]] && SHOW_HOST="$HOST"

cat <<EOF

Панель установлена.

  Адрес:        ${SCHEME}://${SHOW_HOST}:${PORT}
EOF

if [[ -n "$PUBLIC_ADDR" ]]; then
  cat <<EOF
  Адрес для узлов: https://${PUBLIC_ADDR}

EOF
fi

cat <<EOF
  Каталог:      ${DIR}
  Состояние:    ${DIR}/data (включая master.key — сохраните его в надёжном месте)
  Compose:      ${COMPOSE_FILE}

EOF

if [[ -n "$PUBLIC_HOST" && "$PUBLIC_HOST" != "127.0.0.1" && "$PUBLIC_HOST" != "localhost" ]]; then
  case "$PUBLIC_HOST" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
      warn "публичный адрес ${PUBLIC_HOST} частный — удалённые узлы его не увидят" ;;
  esac
fi

if [[ $HOST_IS_LOCAL -eq 0 && "$TLS" != "auto" ]]; then
  warn "панель доступна в локальной сети по HTTP. Включите HTTPS: --tls auto"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    warn "ufw активен: разрешите порт ${PORT}/tcp из локальной сети, например: ufw allow from 192.168.0.0/16 to any port ${PORT} proto tcp"
  fi
fi

if [[ -n "$TOKEN" ]]; then
  cat <<EOF
  Код первичной настройки (одноразовый):

      ${TOKEN}

  Откройте панель в браузере и введите этот код.
  Если вы в одной сети с сервером — адрес из строки «Адрес» выше открывается напрямую.
  Если панель слушает 127.0.0.1, подключитесь через SSH-туннель:

      ssh -L ${PORT}:127.0.0.1:${PORT} <пользователь>@<сервер>

  и откройте ${SCHEME}://127.0.0.1:${PORT}

EOF
else
  warn "файл с кодом настройки не найден (панель, возможно, уже настроена)"
fi

cat <<EOF
  Полезные команды (${DOCKER_HINT}):

      cd ${DIR} && ${DOCKER_CMD} logs -f
      cd ${DIR} && ${DOCKER_CMD} restart
EOF

if [[ $HAVE_COMPOSE -eq 1 ]]; then
  cat <<EOF
      cd ${DIR} && ${DOCKER_CMD} pull && ${DOCKER_CMD} up -d
EOF
else
  cat <<EOF
      cd ${DIR} && sudo ./run.sh          # перезапуск без compose
EOF
fi

if [[ $GROUP_ADDED -eq 1 ]]; then
  cat <<EOF

  Пользователь ${TARGET_USER} добавлен в группу docker. Чтобы работать без sudo,
  перелогиньтесь или выполните:  newgrp docker

EOF
fi
