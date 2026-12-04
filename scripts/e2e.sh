#!/bin/sh
# Runs the end-to-end scenarios (e2e/) against the running qfa-server.
# Usage: scripts/e2e.sh [go test -run pattern]
#   QFA_E2E_KERNEL=<build id>  reuse a kernel build (else QFA_E2E_LINUX_SRC is built)
#   QFA_E2E_BISECT_SRC=<repo>   TestBisect's repository (scripts/make-bisect-repo.sh)
set -eu
cd "$(dirname "$0")/.."
ws=$(sed -n 's/^QFA_WORKSPACES=//p' deploy/.env | cut -d: -f1)
if [ -z "$ws" ]; then
	echo "QFA_WORKSPACES is not set in deploy/.env" >&2
	exit 1
fi
dest="$ws/qfa-e2e"
mkdir -p "$dest/linux" "$dest/windows"
cp -r examples/linux/qfa_hello "$dest/linux/"
for d in examples/windows/*/; do
	cp -r "$d" "$dest/windows/"
done
./scripts/wait-ready.sh
exec docker run --rm --network host -u "$(id -u):$(id -g)" -e HOME=/tmp \
	-e GOMODCACHE=/w/.cache/gomod -e GOCACHE=/w/.cache/gobuild \
	-e QFA_URL="${QFA_URL:-http://127.0.0.1:7700/mcp}" \
	-e QFA_E2E_WS="$dest" \
	-e QFA_E2E_KERNEL="${QFA_E2E_KERNEL:-}" \
	-e QFA_E2E_LINUX_SRC="${QFA_E2E_LINUX_SRC:-}" \
	-e QFA_E2E_FUZZ_KERNEL="${QFA_E2E_FUZZ_KERNEL:-}" \
	-e QFA_E2E_RR="${QFA_E2E_RR:-}" \
	-e QFA_E2E_BISECT_SRC="${QFA_E2E_BISECT_SRC:-}" \
	-e QFA_E2E_FAULTS_KERNEL="${QFA_E2E_FAULTS_KERNEL:-}" \
	-v "$PWD:/w" -w /w "${GO_IMAGE:-golang:1.25}" \
	go test -tags e2e -count=1 -timeout 4h -v -run "${1:-.}" ./e2e
