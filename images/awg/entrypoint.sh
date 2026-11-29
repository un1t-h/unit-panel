#!/bin/sh
# Точка входа контейнера AmneziaWG.
#
# Поднимает интерфейс из /config/awg0.conf через awg-quick с userspace-реализацией
# amneziawg-go, затем держит контейнер живым и корректно опускает интерфейс при остановке.
set -eu

CONF="${AWG_CONF:-/config/awg0.conf}"
export WG_QUICK_USERSPACE_IMPLEMENTATION="${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}"

if [ ! -f "$CONF" ]; then
  echo "нет файла конфигурации $CONF" >&2
  exit 1
fi

cleanup() {
  awg-quick down "$CONF" >/dev/null 2>&1 || true
}
trap cleanup TERM INT

awg-quick up "$CONF"

# Держим процесс: контейнер живёт, пока интерфейс поднят.
while :; do
  sleep 3600 &
  wait $! || true
done
