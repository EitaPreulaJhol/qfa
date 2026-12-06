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
# qemux's scripts, adjusted (each change opt-in, checked so a qemux update
# that moves the code fails the build instead of dropping it):
#  - QFA_ARGS_FILE: arguments (one per line) appended to QEMU's command
#    line; qemux splits ARGUMENTS on spaces, and SMBIOS strings have them.
#  - BALLOON=N: no virtio-balloon (qemux always adds one to Linux guests).
#  - SMBIOS_HOST_SERIAL=N: do not copy the host's product serial into the
#    guest's SMBIOS (qemux does, for a stable identity).
#  - SATA_ONBOARD=Y: SATA disks on the ports of Q35's onboard AHCI (00:1f.2,
#    ide.0-5), not each on an AHCI controller of its own at 00:0a.0 and on.
RUN set -e; \
    sed -i 's|^info "Booting image\${BOOT_DESC} using QEMU v\$version..." && echo$|&\nif [ -n "${QFA_ARGS_FILE:-}" ] \&\& [ -f "$QFA_ARGS_FILE" ]; then mapfile -t qfaArgs < "$QFA_ARGS_FILE"; cmd+=("${qfaArgs[@]}"); fi|' /run/entry.sh; \
    grep -q 'QFA_ARGS_FILE' /run/entry.sh; \
    sed -i 's|^  if \[\[ "\${BOOT_MODE,,}" != "windows"\* \]\] \|\| enabled "\${BALLOONING:-}"; then$|  if ! disabled "${BALLOON:-}" \&\& { [[ "${BOOT_MODE,,}" != "windows"* ]] \|\| enabled "${BALLOONING:-}"; }; then|' /run/config.sh; \
    grep -q 'disabled "${BALLOON:-}"' /run/config.sh; \
    sed -i 's|^detectSmbiosSerial$|disabled "${SMBIOS_HOST_SERIAL:-}" \&\& SM_BIOS="" \|\| detectSmbiosSerial|' /run/boot.sh; \
    grep -q 'SMBIOS_HOST_SERIAL' /run/boot.sh; \
    sed -i 's|^createDevice () {$|qfaOnboard () { enabled "${SATA_ONBOARD:-}" \&\& [ "$1" -ge 3 ] \&\& [ "$1" -le 8 ]; }\nqfaAhci () { qfaOnboard "$1" \|\| echo "-device ich9-ahci,id=ahci$1,addr=$2"; }\nqfaSataBus () { if qfaOnboard "$1"; then echo "ide.$(( $1 - 3 ))"; else echo "ahci$1.0"; fi; }\n\n&|' /run/disk.sh; \
    sed -i 's|^      -device ich9-ahci,id=ahci\${diskIndex},addr=\$diskAddress \\$|      $(qfaAhci "$diskIndex" "$diskAddress") \\|' /run/disk.sh; \
    sed -i 's|bus=ahci\$diskIndex\.0,rotation_rate|bus=$(qfaSataBus "$diskIndex"),rotation_rate|' /run/disk.sh; \
    grep -q '^qfaSataBus ()' /run/disk.sh; grep -q 'qfaAhci "$diskIndex"' /run/disk.sh; grep -q 'bus=$(qfaSataBus' /run/disk.sh
