# Every build/test step runs inside Docker; no host Go toolchain is used.
GO_IMAGE ?= golang:1.25
DOCKER_GO = docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp \
	-e GOMODCACHE=/w/.cache/gomod -e GOCACHE=/w/.cache/gobuild \
	-v $(CURDIR):/w -w /w $(GO_IMAGE)
COMPOSE = docker compose -f deploy/docker-compose.yml --env-file deploy/.env

.PHONY: build winhelper test vet fmt tidy image build-images up down logs e2e

WINHELPER = internal/winhelper/qfa-winhelper.exe

# The Windows helper is embedded in qfa-server, so it is built first.
winhelper:
	$(DOCKER_GO) sh -c 'GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(WINHELPER) ./cmd/qfa-winhelper'

build: winhelper
	$(DOCKER_GO) sh -c 'CGO_ENABLED=0 go build -o bin/ ./cmd/qfa-server ./cmd/qfa'

test: winhelper
	$(DOCKER_GO) go test -race ./...

vet: winhelper
	$(DOCKER_GO) sh -c 'go vet ./... && go vet -tags e2e ./e2e && GOOS=windows go vet ./cmd/qfa-winhelper'

# End-to-end scenarios against the running stack (real VMs; tens of minutes).
# RUN=TestLinux to pick one; QFA_E2E_KERNEL=<build id> reuses a kernel build.
e2e:
	./scripts/e2e.sh "$(RUN)"

fmt:
	$(DOCKER_GO) gofmt -w cmd internal e2e

tidy:
	$(DOCKER_GO) go mod tidy

image:
	docker build -t qfa/server:dev .

build-images:
	docker build -t qfa/build-linux:dev images/build-linux
	docker build -t qfa/build-windows:dev images/build-windows
	docker build -f images/qemu/Dockerfile --build-context patches=patches --target build -t qfa/build-qemu:dev images/qemu
	docker build -f images/qemu/Dockerfile --build-context patches=patches -t qfa/qemu:dev images/qemu

up: build-images
	$(COMPOSE) up -d --build
	@./scripts/wait-ready.sh

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f qfa-server
