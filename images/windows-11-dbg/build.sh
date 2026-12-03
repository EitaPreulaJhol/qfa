#!/usr/bin/env bash
# Builds the windows-11-dbg base image for qfa:
#   Windows 11 Enterprise (evaluation, 90 days) installed unattended by
#   dockurr/windows, then prepared by oem/install.bat (virtio drivers + QEMU
#   guest agent, Debugging Tools for Windows, testsigning, kernel debugging
#   on COM2, no auto-reboot on bugcheck, no Windows Update).
#
# Usage: images/windows-11-dbg/build.sh <QFA_ROOT> [work dir]
# Takes 30-60 minutes (ISO download + install) and ~25 GB of disk.
set -euo pipefail

root=${1:?usage: build.sh <QFA_ROOT> [work dir]}
work=${2:-$root/build/windows-11-dbg}
here=$(cd "$(dirname "$0")" && pwd)
name=windows-11-dbg

mkdir -p "$work/storage" "$work/oem"
cp "$here/oem/install.bat" "$work/oem/"
[ -f "$work/oem/winsdksetup.exe" ] ||
  curl -sSLf -o "$work/oem/winsdksetup.exe" "https://go.microsoft.com/fwlink/?linkid=2382519"
[ -f "$work/oem/virtio-win-guest-tools.exe" ] ||
  curl -sSLf -o "$work/oem/virtio-win-guest-tools.exe" \
    https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win-guest-tools.exe

# install.bat shuts the VM down when done, which ends the container.
docker rm -f qfa-wininstall >/dev/null 2>&1 || true
docker run --name qfa-wininstall --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN \
  -v "$work/storage:/storage" -v "$work/oem:/oem" \
  -e VERSION=11e -e RAM_SIZE=8G -e CPU_CORES=8 -e DISK_SIZE=64G -e DISK_FMT=qcow2 \
  dockurr/windows
docker rm qfa-wininstall >/dev/null

# Flatten the installed disk into the image store.
docker run --rm -v "$work/storage:/in:ro" -v "$root/images:/out" --entrypoint qemu-img qemux/qemu \
  convert -p -O qcow2 /in/data.qcow2 "/out/.$name.qcow2.tmp"
mv "$root/images/.$name.qcow2.tmp" "$root/images/$name.qcow2"
cat > "$root/images/$name.json" <<EOF
{
  "name": "$name",
  "os": "windows",
  "boot_mode": "windows",
  "description": "Windows 11 Enterprise evaluation (90 days from install) for driver/kernel debugging: QEMU guest agent (guest_exec runs as SYSTEM), virtio drivers, test signing on, kernel debugging on COM2 (kd_attach), kernel memory dumps without auto-reboot, Windows Update off, Debugging Tools for Windows (kd.exe/cdb.exe) so the image can also serve as kd_attach's debugger VM. C:\\\\qfa is a work dir excluded from Defender. Local admin user Docker, password admin (dockurr/windows defaults; the VMs are isolated)."
}
EOF
echo "image $name ready"
