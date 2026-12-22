#!/bin/sh
# Runs qfa-server on macOS, VMs on the host's QEMU (HVF). make mac builds it
# first. Settings: the QFA_* variables of deploy/.env.example; QFA_ROOT
# defaults to ~/qfa (it must be on APFS, not exFAT or a network volume).
set -eu
bin=$1
export QFA_ROOT="${QFA_ROOT:-$HOME/qfa}"
export QFA_ADDR="${QFA_ADDR:-127.0.0.1:${QFA_PORT:-7700}}"
# Docker Desktop need not have a socket at the usual place.
if [ -z "${QFA_DOCKER_HOST:-}" ] && [ ! -S /var/run/docker.sock ]; then
	QFA_DOCKER_HOST=$(docker context inspect -f '{{.Endpoints.docker.Host}}' 2>/dev/null) && export QFA_DOCKER_HOST || unset QFA_DOCKER_HOST
fi
novnc=1.6.0
sum=5066103959ef4e9b10f37e5a148627360dd8414e4cf8a7db92bdbd022e728aaa

mkdir -p "$QFA_ROOT"
if [ ! -f "$QFA_ROOT/novnc/core/rfb.js" ]; then
	echo "Downloading noVNC $novnc (the web UI's display)"
	tmp=$(mktemp -d "$QFA_ROOT/.novnc-XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	curl -fsSL -o "$tmp/novnc.tgz" "https://github.com/novnc/noVNC/archive/refs/tags/v$novnc.tar.gz"
	echo "$sum  $tmp/novnc.tgz" | shasum -a 256 -c - >/dev/null
	mkdir "$tmp/novnc"
	tar xzf "$tmp/novnc.tgz" -C "$tmp/novnc" --strip-components=1
	mv "$tmp/novnc" "$QFA_ROOT/novnc"
	rm -rf "$tmp"
	trap - EXIT
fi
echo "qfa: http://$QFA_ADDR/  (Ctrl-C stops the server; VMs keep running)"
exec "$bin/qfa-server"
