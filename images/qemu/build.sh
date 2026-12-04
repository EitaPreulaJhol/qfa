#!/bin/bash
# Builds qemu-system-x86_64 from the source in $SRC (a tree or a .tar.xz)
# with the patches in the directories of $PATCHES (space-separated; *.patch,
# applied in name order to a copy), into $OUT.
# The configuration matches Debian's package, which the qemux/qemu image
# ships: same prefix, firmware search path and libraries, so the binary
# drops in for /usr/bin/qemu-system-x86_64 there. Devices Debian builds as
# loadable modules are built in (--disable-modules: Debian's modules are
# tied to Debian's binary). $OBJ, if set, keeps the build directory between
# builds (incremental).
set -eo pipefail
: "${SRC:?}" "${OUT:?}"
JOBS=${JOBS:-$(nproc)}
OBJ=${OBJ:-/tmp/qemu-obj}
mkdir -p "$OBJ" "$OUT"
# Patches apply to a copy: the source tree may be read-only.
work="$OBJ/src"
if [ -f "$SRC" ]; then
  rm -rf "$OBJ/tar" && mkdir -p "$OBJ/tar" && tar xf "$SRC" -C "$OBJ/tar" --strip-components=1
  SRC="$OBJ/tar"
fi
# rsync -c: unchanged files keep their mtimes, so ninja rebuilds only what
# the source or a patch changed.
rsync -a --delete --exclude .git --exclude /build "$SRC"/ "$work".new/
applied=()
for d in $PATCHES; do
  for p in "$d"/*.patch; do
    [ -e "$p" ] || continue
    echo "== qfa: applying $p"
    patch -d "$work".new -p1 --forward --batch < "$p"
    applied+=("$(basename "$p")")
  done
done
mkdir -p "$work"
rsync -a -c --delete "$work".new/ "$work"/
rm -rf "$work".new
cd "$OBJ"
if [ ! -f build/build.ninja ] || [ "$RECONFIGURE" = 1 ]; then
  rm -rf build && mkdir build && cd build
  "$work"/configure --target-list=x86_64-softmmu --prefix=/usr --sysconfdir=/etc \
    --firmwarepath=/usr/share/qemu:/usr/share/seabios:/usr/lib/ipxe/qemu \
    --disable-modules --disable-docs --disable-user --disable-xen --disable-werror \
    --enable-kvm --enable-slirp --enable-vnc --enable-vnc-jpeg --enable-png --enable-vnc-sasl \
    --enable-gnutls --enable-seccomp --enable-linux-aio --enable-linux-io-uring \
    --enable-capstone --enable-tpm --enable-numa --enable-fdt=system --enable-zstd \
    --disable-spice --disable-opengl --disable-sdl --disable-gtk
else
  cd build
fi
ninja -j"$JOBS" qemu-system-x86_64
strip -o "$OUT/qemu-system-x86_64" qemu-system-x86_64
"$OUT/qemu-system-x86_64" --version | head -1 | tee "$OUT/version"
printf '%s\n' "${applied[@]}" > "$OUT/patches"
echo "== qfa: done"
