# qfa's QEMU: qemux/qemu (its boot scripts, firmware, tools) with
# qemu-system-x86_64 rebuilt from source with the patches in patches/.
#   docker build -f images/qemu/Dockerfile --build-context patches=patches -t qfa/qemu:dev images/qemu
# The "build" stage is also qfa/build-qemu: build_qemu builds agents' QEMU
# trees (or this version with more patches) with it, without network.
ARG QEMU_VERSION=11.1.0

FROM debian:trixie-slim AS build
ARG QEMU_VERSION
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ninja-build meson python3 python3-venv python3-wheel python3-setuptools \
      pkg-config flex bison rsync patch wget xz-utils ca-certificates bzip2 \
      libglib2.0-dev libpixman-1-dev libslirp-dev libcapstone-dev libgnutls28-dev libpng-dev \
      libjpeg62-turbo-dev libsasl2-dev libnuma-dev libzstd-dev libseccomp-dev libfdt-dev \
      libaio-dev liburing-dev zlib1g-dev \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /usr/share/qfa \
 && wget -q -O /usr/share/qfa/qemu-${QEMU_VERSION}.tar.xz https://download.qemu.org/qemu-${QEMU_VERSION}.tar.xz \
 && ln -s qemu-${QEMU_VERSION}.tar.xz /usr/share/qfa/qemu.tar.xz
COPY --from=patches . /usr/share/qfa/patches/
COPY build.sh /usr/local/bin/qfa-build-qemu

FROM build AS compile
RUN SRC=/usr/share/qfa/qemu.tar.xz PATCHES=/usr/share/qfa/patches OUT=/out OBJ=/obj qfa-build-qemu

FROM qemux/qemu:latest
COPY --from=compile /out/qemu-system-x86_64 /usr/bin/qemu-system-x86_64
COPY --from=compile /out/version /out/patches /usr/share/qfa-qemu/
