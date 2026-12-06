# The guest agent of qfa's stealth Windows images: QEMU's qemu-ga for
# Windows (x86_64), cross-built with Fedora's mingw-w64 toolchain from the
# QEMU release qfa's QEMU is, with patches/qga/*.patch (a neutral "Platform
# Health Service": phsvc.exe). The result is the exe and the DLLs it needs,
# exported to a directory:
#   docker build -f images/qga/Dockerfile --build-context patches=patches \
#     -o type=local,dest=<dir> images/qga
# images/windows-11-stealth/build.sh installs it in the guest.
ARG QEMU_VERSION=11.1.0

FROM fedora:42 AS build
ARG QEMU_VERSION
RUN dnf install -y --setopt=install_weak_deps=False \
      gcc mingw64-gcc mingw64-binutils mingw64-glib2 mingw64-pkg-config \
      meson ninja-build python3 python3-setuptools git make bison flex diffutils findutils \
      wget xz bzip2 patch \
 && dnf clean all \
 && wget -q -O /qemu.tar.xz https://download.qemu.org/qemu-${QEMU_VERSION}.tar.xz \
 && mkdir /src && tar -xJf /qemu.tar.xz -C /src --strip-components=1 && rm /qemu.tar.xz
COPY --from=patches qga/ /patches-qga/
COPY rename.py /rename.py
RUN cd /src && for p in /patches-qga/*.patch; do echo "== qfa: applying $p"; patch -p1 --no-backup-if-mismatch < "$p"; done \
 && mkdir /obj && cd /obj \
 && /src/configure --cross-prefix=x86_64-w64-mingw32- --target-list= \
      --disable-system --disable-user --disable-tools --disable-docs --disable-werror \
      --enable-guest-agent --disable-qga-vss --disable-guest-agent-msi --enable-trace-backends=nop \
 && ninja qga/qemu-ga.exe \
 && mkdir /out && x86_64-w64-mingw32-strip -o /out/phsvc.exe qga/qemu-ga.exe \
 && python3 /rename.py /out/phsvc.exe \
 && ! grep -aiq qemu /out/phsvc.exe
# What still named QEMU in the exe (assertions' function names and source
# paths, the default virtio-serial path, the relocation directory "qemu-
# bundle"; none of it in qemu-ga's protocol) is renamed in place, the same
# way at every use.
# The DLLs it loads (transitively) from the mingw sysroot, and glib's spawn
# helper (guest-exec runs programs through it). The console helper under
# both names, as virtio-win's qemu-ga has it: the service has no console,
# so glib picks gspawn-win64-helper.exe, and the GUI one does not make the
# pipes the child's standard handles (sc.exe and PowerShell then write to
# a console of their own, and guest-exec returns no output).
RUN set -e; bin=/usr/x86_64-w64-mingw32/sys-root/mingw/bin; \
    todo="/out/phsvc.exe $bin/gspawn-win64-helper.exe $bin/gspawn-win64-helper-console.exe"; \
    cp $bin/gspawn-win64-helper-console.exe /out/; \
    cp $bin/gspawn-win64-helper-console.exe /out/gspawn-win64-helper.exe; \
    while [ -n "$todo" ]; do \
      set -- $todo; f=$1; shift; todo="$*"; \
      for d in $(x86_64-w64-mingw32-objdump -p "$f" | sed -n 's/^\s*DLL Name: //p'); do \
        if [ -f "$bin/$d" ] && [ ! -f "/out/$d" ]; then cp "$bin/$d" /out/; todo="$todo /out/$d"; fi; \
      done; \
    done; \
    ls -l /out

FROM scratch
COPY --from=build /out/ /
