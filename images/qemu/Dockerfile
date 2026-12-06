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

# OVMF for stealth VMs: edk2 of the version Debian's ovmf-generic (in
# qemux/qemu) is, so its VARS templates fit, with patches/ovmf/*.patch.
# Secure Boot support, with SMM (SMM_REQUIRE: VMs need -machine smm=on and
# a secure pflash): authenticated variables (db, dbx, KEK updates) are
# verified in SMM, as on a real board. Without SMM, OVMF verifies them in
# its runtime driver, whose OpenSSL keeps boot-time (physical) pointers that
# SetVirtualAddressMap does not convert: Windows' Secure Boot servicing
# (a db/dbx/KEK update) then bugchecks the OS (0x1E, in OpenSSL's
# get_and_lock). A real machine has the SecureBoot variable, off ("0")
# without keys. Three builds, one
# per MMCONFIG (PCIEXBAR) layout of the boards stealth VMs are: qfa.fd
# 0xE0000000 (X58, as QEMU's), qfa-f8.fd 0xF8000000/64 MB (client boards),
# qfa-80.fd 0x80000000 (Xeon E5, PCI window above it).
FROM debian:trixie-slim AS ovmf
ARG EDK2_TAG=edk2-stable202605
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential uuid-dev acpica-tools nasm python3 python-is-python3 git ca-certificates \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && git clone -q --depth 1 --branch ${EDK2_TAG} https://github.com/tianocore/edk2.git /edk2 \
 && cd /edk2 && git -c advice.detachedHead=false submodule update -q --init --depth 1 \
      CryptoPkg/Library/OpensslLib/openssl CryptoPkg/Library/MbedTlsLib/mbedtls \
      MdeModulePkg/Library/BrotliCustomDecompressLib/brotli BaseTools/Source/C/BrotliCompress/brotli \
      MdePkg/Library/BaseFdtLib/libfdt MdePkg/Library/MipiSysTLib/mipisyst \
      MdeModulePkg/Universal/RegularExpressionDxe/oniguruma SecurityPkg/DeviceSecurity/SpdmLib/libspdm
COPY --from=patches ovmf/ /patches-ovmf/
RUN cd /edk2 && for p in /patches-ovmf/*.patch; do echo "== qfa: applying $p"; git apply "$p"; done \
 && make -s -C BaseTools -j"$(nproc)" >/dev/null \
 && ovmf() { bash -c 'd=("$@"); set --; . ./edksetup.sh >/dev/null && build -s -a X64 -t GCC -b RELEASE -n "$(nproc)" -p OvmfPkg/OvmfPkgX64.dsc -D FD_SIZE_4MB -D TPM2_ENABLE=TRUE -D SECURE_BOOT_ENABLE=TRUE -D SMM_REQUIRE=TRUE "${d[@]}"' ovmf "$@"; } \
 && ovmf \
 && cp Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd /OVMF_CODE_4M.qfa.fd \
 && cp Build/OvmfX64/RELEASE_GCC/FV/OVMF_VARS.fd /OVMF_VARS_4M.qfa.fd \
 && ovmf -D QFA_PCIEXBAR=0xF8000000 -D QFA_PCIEXBAR_SIZE=0x4000000 \
 && cp Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd /OVMF_CODE_4M.qfa-f8.fd \
 && ovmf -D QFA_PCIEXBAR=0x80000000 -D QFA_PCIEXBAR_SIZE=0x10000000 \
 && cp Build/OvmfX64/RELEASE_GCC/FV/OVMF_CODE.fd /OVMF_CODE_4M.qfa-80.fd \
 && ls -l /OVMF_*

# Its Secure Boot variable stores, one per OEM (images/qemu/sbvars.sh).
FROM ovmf AS sbvars
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-virt-firmware openssl \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY sbvars.sh /usr/local/bin/qfa-sbvars
RUN mkdir /sbvars && bash /usr/local/bin/qfa-sbvars /OVMF_VARS_4M.qfa.fd /sbvars

FROM qemux/qemu:latest
COPY --from=ovmf /OVMF_CODE_4M.qfa.fd /OVMF_CODE_4M.qfa-f8.fd /OVMF_CODE_4M.qfa-80.fd /usr/share/OVMF/
COPY --from=sbvars /sbvars/ /usr/share/OVMF/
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
#  - QFA_OVMF_CODE=<file in /usr/share/OVMF>: the UEFI firmware's code,
#    instead of the boot mode's (OVMF_CODE_4M.qfa.fd: patches/ovmf), and
#    QFA_OVMF_VARS its variable store template (OVMF_VARS_4M.qfa-*.fd).
#  - QFA_EARLY_ARGS: arguments before qemux's devices (PCIe root ports
#    that qemux's NIC goes behind).
#  - QFA_ISO_CDROM=Y: a hybrid ISO at /boot.iso stays a read-only CD (its
#    El Torito boot), not a writable USB disk: the ISO is qfa's store's,
#    mounted read-only and shared by installs.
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
    grep -q '^qfaSataBus ()' /run/disk.sh; grep -q 'qfaAhci "$diskIndex"' /run/disk.sh; grep -q 'bus=$(qfaSataBus' /run/disk.sh; \
    sed -i 's|^      OVMF="/usr/share/OVMF"$|&\n      [ -n "${QFA_OVMF_CODE:-}" ] \&\& ROM="$QFA_OVMF_CODE"\n      [ -n "${QFA_OVMF_VARS:-}" ] \&\& VARS="$QFA_OVMF_VARS"|' /run/boot.sh; \
    grep -q 'ROM="$QFA_OVMF_CODE"' /run/boot.sh; grep -q 'VARS="$QFA_OVMF_VARS"' /run/boot.sh; \
    sed -i 's|^  ARGS="-nodefaults \$MEM_OPTS |  ARGS="-nodefaults ${QFA_EARLY_ARGS:-} $MEM_OPTS |' /run/config.sh; \
    grep -q 'ARGS="-nodefaults ${QFA_EARLY_ARGS:-} ' /run/config.sh; \
    sed -i 's|^        if \[\[ "\${BOOT_MODE:-}" == "windows"\* \]\]; then$|        if enabled "${QFA_ISO_CDROM:-}" \|\| [[ "${BOOT_MODE:-}" == "windows"* ]]; then|' /run/disk.sh; \
    grep -q 'if enabled "${QFA_ISO_CDROM:-}"' /run/disk.sh
