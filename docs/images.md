[qfa](../README.md) › Images and ISOs

# Images and ISOs

The New VM page and `vm_quick_create` download a distribution's image by
themselves. This is for your own images, Windows and ISOs.

## Base images

Any qcow2 with `console=ttyS0` works, e.g. Debian's nocloud image:

```sh
curl -Lo "$QFA_ROOT/images/debian12.qcow2" \
  https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.qcow2
echo '{"os":"linux","description":"Debian 12 nocloud (root, no password)"}' \
  > "$QFA_ROOT/images/debian12.json"
```

An image is `$QFA_ROOT/images/<name>.qcow2`, plus optional `<name>.json`:

| field | meaning |
|---|---|
| `os` | `linux` (default) or `windows`; picks the shell for `guest_exec` |
| `description` | shown to agents |
| `container_image` | VM container image (default `qemux/qemu`; e.g. `dockurr/windows`) |
| `boot_mode` | qemus `BOOT_MODE` (`uefi`, `legacy`, `windows_secure`, ...) |
| `env` | extra qemus env vars |
| `kernel_root` | `root=` for direct kernel boots (default `/dev/sda1`) |
| `stealth` | `true`: every VM of the image is a stealth VM (an image without virtio drivers) |
| `agent` | the guest agent's channel: virtio-serial (default) or `isa-serial` (COM1, the Windows agent run as `qemu-ga -m isa-serial -p COM1`) |

`images/windows-11-dbg/build.sh` and `images/windows-11-stealth/build.sh`
build the Windows images.

For full functionality, bake into the image: `console=ttyS0` on the kernel
command line, `qemu-guest-agent`, and the `pvpanic` driver.

## Installing from an ISO

Any installation ISO becomes a qfa image, and a VM of it, in one call (the
web UI's *New VM → Deploy from an ISO* is one click). ISOs live in
`QFA_ROOT/isos`: uploaded in the web UI, fetched with `iso_fetch url=`, or
copied there. `iso_list` shows what qfa found in each (the ISO 9660 label
and root directory, UDF) and what it is (`windows`, `linux` or `other`,
and the distribution when the label says), with the suggested settings
for installing it fitted to qfa's free resources: image name, RAM, vCPUs,
disk, network (`isolated`) and install options.

```
vm_create {"iso": "Win11_24H2_English_x64.iso", "install": {"agent": true, "debug": true},
           "deploy": {"image": "windows-11-mine", "auto": true,
                      "target": {"name": "mine", "ttl": "3d"}}}
```

An ISO VM boots the ISO onto a blank disk (`disk_gib`, default 64 GiB for
Windows, 32 otherwise; sparse). The ISO is mounted read-only and attached
as a CD, also when it is hybrid (qfa's `QFA_ISO_CDROM`).

- **Windows** installs unattended in `dockurr/windows`, which recognizes
  the edition, writes the answer file and adds its virtio drivers. qfa
  gives it an `install.bat` that runs at the end of setup: `agent` installs
  the virtio guest tools (the guest agent: `guest_exec` and the others;
  `kd_dump`'s crash dump header), `debug` sets test signing, kernel
  debugging on COM2 (`kd_attach`), kernel dumps without auto-reboot and no
  updates or sleep (as windows-11-dbg), `debuggers` installs kd.exe
  (downloaded: needs a network). `install.user` and `password` set the
  local administrator (default Docker / admin). It powers the VM off when
  done.
- **Other ISOs** boot in qfa's own container (plain UEFI) and install
  through the VM's display in the web UI (or its serial console); power the
  guest off when done. Install the distribution's `qemu-guest-agent` for
  the agent tools.

With `deploy`, once the guest powers off, the disk is saved as
`deploy.image` (`image_create_from_vm`; its `parent` is `iso:<name>`), a VM
is created from it if `deploy.target` says so, and the ISO VM is
destroyed. The target takes `vm_create`'s `ports`, `firewall` and
`cloud_init` (checked when the install starts); cloud-init needs it in the
installed system (Ubuntu Server has it, Debian's netinst does not). `auto` waits for the power-off, and only finishes if the
install looks complete (dockurr's marker of a finished Windows install,
or a disk with a partition table or boot sector); otherwise the deploy is `failed`
and the VM stays. `deploy_finish` saves it by hand at any time (an
installer that reboots instead of powering off) and retries a failed
deploy. Images made this way keep their virtio drivers: they are not
stealth (`images/windows-11-stealth/build.sh` makes stealth ones).
