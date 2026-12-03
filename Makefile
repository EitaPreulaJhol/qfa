# Every build/test step runs inside Docker; no host Go toolchain is used.
GO_IMAGE ?= golang:1.25
DOCKER_GO = docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp \
	-e GOMODCACHE=/w/.cache/gomod -e GOCACHE=/w/.cache/gobuild \
	-v $(CURDIR):/w -w /w $(GO_IMAGE)
COMPOSE = docker compose -f deploy/docker-compose.yml --env-file deploy/.env

.PHONY: build winhelper test vet fmt tidy image build-images up down logs

WINHELPER = internal/winhelper/qfa-winhelper.exe

# The Windows helper is embedded in qfa-server, so it is built first.
winhelper:
	$(DOCKER_GO) sh -c 'GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(WINHELPER) ./cmd/qfa-winhelper'

build: winhelper
	$(DOCKER_GO) sh -c 'CGO_ENABLED=0 go build -o bin/ ./cmd/qfa-server ./cmd/qfa'

test: winhelper
	$(DOCKER_GO) go test -race ./...

vet: winhelper
	$(DOCKER_GO) sh -c 'go vet ./... && GOOS=windows go vet ./cmd/qfa-winhelper'


fmt:
	$(DOCKER_GO) gofmt -w cmd internal

tidy:
	$(DOCKER_GO) go mod tidy

image:
	docker build -t qfa/server:dev .

build-images:
	docker build -t qfa/build-linux:dev images/build-linux
	docker build -t qfa/build-windows:dev images/build-windows

up: build-images
	$(COMPOSE) up -d --build
	@./scripts/wait-ready.sh

down:
	$(COMPOSE) down

logs:
	$(COMPOSE) logs -f qfa-server
