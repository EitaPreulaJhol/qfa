# syntax=docker/dockerfile:1
FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
      -o internal/winhelper/qfa-winhelper.exe ./cmd/qfa-winhelper \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/qfa-server ./cmd/qfa-server

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-utils gdb binutils ca-certificates \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/qfa-server /usr/local/bin/qfa-server
EXPOSE 7700
ENTRYPOINT ["/usr/local/bin/qfa-server"]
