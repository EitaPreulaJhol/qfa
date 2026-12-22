#!/bin/sh
# Turns a Debian 12 "nocloud" guest into the qfa debug image. Run inside a
# VM created with network "nat", then save it with image_create_from_vm:
#
#   qfa call vm_create '{"image":"debian12","network":"nat","wait_for_serial":"login: ?$"}'
#   qfa call serial_send '{"vm_id":"<id>","text":"root","expect":"# $"}'
#   (paste this script through serial_send, expect "PREP_DONE")
#   qfa call image_create_from_vm '{"vm_id":"<id>","name":"debian12-dbg","description":"..."}'
#   qfa call vm_destroy '{"vm_id":"<id>"}'
set -e
export DEBIAN_FRONTEND=noninteractive

apt-get update -q
apt-get install -y -q \
  qemu-guest-agent build-essential "linux-headers-$(uname -r)" \
  gdb gdbserver strace trace-cmd bpftrace linux-perf kmod

# Root autologin on the serial console: agents get a shell without a login dance.
mkdir -p /etc/systemd/system/serial-getty@ttyS0.service.d
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %%I $TERM\n' \
  > /etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf

echo kernel.sysrq=1 > /etc/sysctl.d/90-qfa.conf
# VMs usually run with network "none"; don't stall boot waiting for DHCP.
systemctl mask systemd-networkd-wait-online.service

apt-get clean
fstrim -av   # discarded blocks are dropped when the image is flattened
echo PREP_DONE
