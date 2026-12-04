#!/bin/sh
# Prepares the git repository TestBisect bisects: a copy of a kernel tree
# (hard links, so it costs little space) with four commits on top: good, a
# harmless change, the "bug" (a pr_warn the test looks for in dmesg), and a
# docs-only change. The source tree is not modified: every changed file is
# rewritten (sed -i), which breaks its hard link.
# Usage: scripts/make-bisect-repo.sh <kernel tree> <new repo dir>
#   (both in the same workspace filesystem)
set -eu
src=$(realpath "$1")
dst=$(realpath -m "$2")
[ -e "$dst/.git" ] && { echo "$dst exists"; exit 0; }
parent=$(dirname "$dst")
docker run --rm --network none -v "$src:$src:ro" -v "$parent:$parent" --entrypoint bash \
	"${BUILD_IMAGE:-qfa/build-linux:dev}" -c '
set -e
git config --global --add safe.directory "*"
cp -al "$0" "$1" && cd "$1"
g() { git -c user.name=qfa -c user.email=qfa@localhost "$@"; }
git init -q
git add -A && g commit -qm "base: good"
sed -i "1a /* qfa bisect: harmless change */" init/main.c && g commit -qam "harmless change in init/main.c"
sed -i "/system_state = SYSTEM_RUNNING;/a \\\\tpr_warn(\"qfa-bisect-bug\\\\n\");" init/main.c && g commit -qam "introduce the bug"
sed -i "1a qfa bisect: docs only" README && g commit -qam "docs only"
git log --oneline' "$src" "$dst"
