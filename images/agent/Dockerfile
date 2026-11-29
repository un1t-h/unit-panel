# Образ агента: debian-slim с nftables и iproute2.
#
# nftables 1.0 (bookworm) падает при работе в сети хоста с таблицами,
# созданными более новым nft, поэтому база — trixie (nft 1.1.3).
#
# Агенту нужны nft/ip для маршрутизации на узле (ТЗ §8): правила живут в отдельной
# таблице inet vpnpanel, чужой файрвол не затрагивается.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates nftables iproute2 procps \
 && rm -rf /var/lib/apt/lists/*

COPY vpnpanel /usr/local/bin/vpnpanel
COPY ca.pem /config/ca.pem

ENTRYPOINT ["/usr/local/bin/vpnpanel", "agent"]
