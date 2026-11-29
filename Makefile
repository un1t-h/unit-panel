# Сборка панели: интерфейс, бинарник, образ, тесты.

VERSION     ?= 0.1.0
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE  ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -s -w \
	-X vpnpanel/internal/version.Version=$(VERSION) \
	-X vpnpanel/internal/version.Commit=$(COMMIT) \
	-X vpnpanel/internal/version.BuildDate=$(BUILD_DATE)
IMAGE       ?= vpnpanel:$(VERSION)
GO          ?= go
NPM         ?= npm

.PHONY: all ui build test vet fmt tidy image clean dev

all: ui build

# Сборка интерфейса в web/dist.
ui:
	cd web && $(NPM) ci --no-audit --no-fund && $(NPM) run build

# Бинарник панели.
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/vpnpanel ./cmd/vpnpanel

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

tidy:
	$(GO) mod tidy

image: ui
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) -t $(IMAGE) .

# Локальная разработка: vite на 5173 проксирует /api на 127.0.0.1:8443.
dev:
	cd web && $(NPM) run dev

clean:
	rm -rf bin web/dist/*
