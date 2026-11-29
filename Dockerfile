# syntax=docker/dockerfile:1

# 1. Сборка интерфейса.
FROM node:22-bookworm-slim AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# 2. Сборка бинарника (без cgo, статический).
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY images/ ./images/
COPY web/embed.go ./web/embed.go
COPY --from=ui /src/web/dist ./web/dist
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w \
      -X vpnpanel/internal/version.Version=${VERSION} \
      -X vpnpanel/internal/version.Commit=${COMMIT} \
      -X vpnpanel/internal/version.BuildDate=${BUILD_DATE}" \
    -o /out/vpnpanel ./cmd/vpnpanel

# 3. Минимальный рантайм.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata wget \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 vpnpanel \
 && useradd --uid 10001 --gid vpnpanel --home-dir /data --no-create-home --shell /usr/sbin/nologin vpnpanel \
 && mkdir -p /data && chown vpnpanel:vpnpanel /data

COPY --from=build /out/vpnpanel /usr/local/bin/vpnpanel

ENV VPNPANEL_DATA_DIR=/data \
    VPNPANEL_LISTEN=127.0.0.1:8443

USER vpnpanel
VOLUME ["/data"]
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 \
  CMD addr=$(echo "$VPNPANEL_LISTEN" | sed 's/0\.0\.0\.0/127.0.0.1/'); \
      wget -qO- "http://$addr/api/health" >/dev/null 2>&1 || \
      wget -qO- --no-check-certificate "https://$addr/api/health" >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/vpnpanel"]
CMD ["panel"]
