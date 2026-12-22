# Every build/test step runs inside Docker; no host Go toolchain is used.
GO_IMAGE ?= golang:1.25
DOCKER_GO = docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp \
	-e GOMODCACHE=/w/.cache/gomod -e GOCACHE=/w/.cache/gobuild \
	-v $(CURDIR):/w -w /w $(GO_IMAGE)
COMPOSE = docker compose -f deploy/docker-compose.yml --env-file deploy/.env

.PHONY: mac mac-build build helpers test vet fmt fmt-check check hooks tidy image build-images wdk-image up down logs e2e

WINHELPER = internal/winhelper/qfa-winhelper.exe
LINHELPER = internal/linhelper/qfa-linhelper

# The guest helpers are embedded in qfa-server, so they are built first.
helpers:
	$(DOCKER_GO) sh -c 'GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(WINHELPER) ./cmd/qfa-winhelper && \
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(LINHELPER) ./cmd/qfa-linhelper'

build: helpers
	$(DOCKER_GO) sh -c 'CGO_ENABLED=0 go build -o bin/ ./cmd/qfa-server ./cmd/qfa'

# macOS: VMs run natively on HVF, without containers (docs/macos.md).
MAC_ARCH ?= $(if $(filter arm64,$(shell uname -m)),arm64,amd64)
mac-build: helpers
	$(DOCKER_GO) sh -c 'GOOS=darwin GOARCH=$(MAC_ARCH) CGO_ENABLED=0 go build -o bin/darwin-$(MAC_ARCH)/ ./cmd/qfa-server ./cmd/qfa'

mac: mac-build
	./scripts/mac-up.sh bin/darwin-$(MAC_ARCH)

test: helpers
	$(DOCKER_GO) go test -race ./...

vet: helpers
	$(DOCKER_GO) sh -c 'go vet ./... && go vet -tags e2e ./e2e && GOOS=windows go vet ./cmd/qfa-winhelper'

# End-to-end scenarios against the running stack (real VMs; tens of minutes).
# RUN=TestLinux to pick one; QFA_E2E_KERNEL=<build id> reuses a kernel build.
e2e:
	./scripts/e2e.sh "$(RUN)"

fmt:
	$(DOCKER_GO) gofmt -w cmd internal e2e

# Fails listing the files gofmt would change.
fmt-check:
	@out=$$($(DOCKER_GO) gofmt -l cmd internal e2e); \
	if [ -n "$$out" ]; then echo "gofmt needed (make fmt):"; echo "$$out"; exit 1; fi

# What CI runs: formatting, vet and the unit tests (race detector on).
check: fmt-check vet test

# Runs fmt-check and vet before every commit (scripts/pre-commit).
hooks:
	ln -sf ../../scripts/pre-commit .git/hooks/pre-commit

tidy:
	$(DOCKER_GO) go mod tidy

image:
	docker build -t qfa/server:dev .

build-images:
	docker build -t qfa/build-linux:dev images/build-linux
	docker build -t qfa/build-windows:dev images/build-windows
	docker build -f images/qemu/Dockerfile --build-context patches=patches --target build -t qfa/build-qemu:dev images/qemu
	docker build -f images/qemu/Dockerfile --build-context patches=patches -t qfa/qemu:dev images/qemu

# Windows drivers in C++, or with Microsoft's headers (docs/windows.md).
ACCEPT_MICROSOFT_LICENSES ?= no
wdk-image:
	docker build --build-arg ACCEPT_MICROSOFT_LICENSES=$(ACCEPT_MICROSOFT_LICENSES) -t qfa/build-windows-wdk:dev images/build-windows-wdk

up: build-images
	$(COMPOSE) up -d --build
	@./scripts/wait-ready.sh

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f qfa-server
