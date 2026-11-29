# Образ AmneziaWG для узла: userspace-реализация + утилиты awg/awg-quick.
# Собирается на самом узле (реестр не нужен), версии закреплены тегами.
FROM golang:1.27-bookworm AS gobuild
ARG AWG_GO_VERSION=v3.1.20261116
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl make \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/src.tar.gz \
      "https://github.com/amnezia-vpn/amneziawg-go/archive/refs/tags/${AWG_GO_VERSION}.tar.gz" \
 && mkdir -p /src \
 && tar xzf /tmp/src.tar.gz -C /src \
 && mv /src/amneziawg-go-* /src/amneziawg-go \
 && make -C /src/amneziawg-go

FROM debian:bookworm-slim AS tools
ARG AWG_TOOLS_VERSION=v3.1.20260812
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl build-essential make pkg-config bash \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/src.tar.gz \
      "https://github.com/amnezia-vpn/amneziawg-tools/archive/refs/tags/${AWG_TOOLS_VERSION}.tar.gz" \
 && mkdir -p /src \
 && tar xzf /tmp/src.tar.gz -C /src \
 && mv /src/amneziawg-tools-* /src/tools \
 && make -C /src/tools/src WITH_WGQUICK=yes WITH_BASHCOMPLETION=no WITH_SYSTEMDUNITS=no \
 && make -C /src/tools/src install DESTDIR=/out WITH_WGQUICK=yes

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 iptables iputils-ping ca-certificates procps bash curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=gobuild /src/amneziawg-go/amneziawg-go /usr/bin/amneziawg-go
COPY --from=tools /out/usr/bin/ /usr/bin/
COPY entrypoint.sh /usr/local/bin/awg-entrypoint
RUN chmod 0755 /usr/local/bin/awg-entrypoint
ENTRYPOINT ["/usr/local/bin/awg-entrypoint"]
