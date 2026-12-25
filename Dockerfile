# syntax=docker/dockerfile:1
FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
      -o internal/winhelper/qfa-winhelper.exe ./cmd/qfa-winhelper \
 && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
      -o internal/linhelper/qfa-linhelper ./cmd/qfa-linhelper \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/qfa-server ./cmd/qfa-server
# dwarf2json turns a vmlinux's DWARF into Volatility 3 symbols (mem_analyze).
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOBIN=/out CGO_ENABLED=0 go install github.com/volatilityfoundation/dwarf2json@v0.9.0

# crash 9 (embedded gdb 16.2): trixie's crash 8.0.6 embeds gdb 10.2, which
# cannot read the DWARF5 of current kernels well enough to open their dumps.
FROM debian:trixie-slim AS crash
ARG CRASH_VERSION=9.0.3
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential bison flex texinfo wget curl ca-certificates \
      libncurses-dev zlib1g-dev liblzo2-dev libsnappy-dev libzstd-dev libgmp-dev libmpfr-dev
WORKDIR /src
RUN curl -sSLf https://github.com/crash-utility/crash/archive/refs/tags/${CRASH_VERSION}.tar.gz | tar xz --strip-components=1 \
 && curl -sSLf -o gdb-16.2.tar.gz https://ftp.gnu.org/gnu/gdb/gdb-16.2.tar.gz \
 && make -j"$(nproc)" lzo snappy zstd >/dev/null \
 && strip crash && install -m755 crash /out-crash
# qfa-kcov: runs a command with KCOV in a Linux guest (cov_run); static, so
# it runs on any guest userland.
COPY tools/qfa-kcov/qfa-kcov.c /src-kcov/
RUN gcc -static -O2 -Wall -o /out-kcov /src-kcov/qfa-kcov.c && strip /out-kcov

FROM debian:trixie-slim
COPY --from=crash /out-crash /usr/local/bin/crash
COPY --from=crash /out-kcov /usr/local/lib/qfa/qfa-kcov
ARG VOLATILITY_VERSION=2.28.2
RUN apt-get update \
 && apt-get install -y --no-install-recommends qemu-utils gdb binutils ca-certificates python3-drgn python3-venv xorriso xz-utils zstd \
      libncursesw6 zlib1g liblzo2-2 libsnappy1v5 libzstd1 libgmp10 libmpfr6 \
 && python3 -m venv /opt/volatility3 \
 && /opt/volatility3/bin/pip install --no-cache-dir volatility3==${VOLATILITY_VERSION} capstone pycryptodome \
 && ln -s /opt/volatility3/bin/vol /usr/local/bin/vol \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/dwarf2json /usr/local/bin/dwarf2json
COPY --from=build /out/qfa-server /usr/local/bin/qfa-server
# noVNC (MPL-2.0), for the web UI's live display, from the VM image.
COPY --from=qemux/qemu:latest /usr/share/novnc /usr/share/novnc
EXPOSE 7700
ENTRYPOINT ["/usr/local/bin/qfa-server"]
