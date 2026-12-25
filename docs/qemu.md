[qfa](../README.md) › qfa's QEMU and build_qemu

# qfa's QEMU and build_qemu

VMs run on qfa's own build of QEMU, `qfa/qemu:dev`: the `qemux/qemu` image
with `qemu-system-x86_64` rebuilt from source (`images/qemu`, QEMU 11.1.0)
with the patches in `patches/` (applied in name order with `patch -p1`). It
is configured like Debian's package that `qemux/qemu` ships (prefix,
firmware path, libraries), with Debian's loadable modules built in, so it
drops in. `make build-images` (and `make up`) rebuild it when `patches/`
changes. Current patches:

| Patch | What it does |
|---|---|
| `0001-intel-iommu-dma-opt-in.patch` | `-device intel-iommu,dma-opt-in=on` sets `DMA_CTRL_PLATFORM_OPT_IN` in the ACPI DMAR table, which Windows needs to use the emulated IOMMU for Kernel DMA Protection / VBS. Off by default. |
| `0002-serial-rx-fifo-size.patch` | `isa-serial,rx-fifo-size=N` buffers up to N received bytes whether or not the guest enabled the FIFO, so the Windows hypervisor's kd (which gives up on a packet after ~70 ms) gets whole packets. Off by default. |
| `0003-stealth-ids.patch` | For `stealth`: `-machine x-stealth=on` drops WAET, fw_cfg's ACPI node and the FADT hypervisor id, names the hotplug resource devices with numbers and has "AMI " create the tables; PCI `x-id-vendor`/`x-id-device`/`x-id-subsys-vendor`/`x-id-subsys` and USB `x-manufacturer`/`x-product`/`x-id-vendor`/`x-id-product` replace a device model's ids; display `x-edid-*` describe a real monitor; SMBIOS type 4 and 17 `x-*` options set caches, socket, voltage, memory type and the like, type 17 `x-slots`/`x-max-mb` the board's memory slots, their modules (type 19: their total) and capacity; on stealth machines `max-ram-below-4g` is where RAM below 4 GB ends, above QEMU's split as well; x86 CPU `x-l2-cache-kb`/`-ways` and `x-l3-cache-kb`/`-ways` put a real part's caches in CPUID leaves 4 and 2; `x-tsc-frequency-host` takes KVM's TSC frequency as if given with `tsc-frequency`, so a VM with `invtsc` can still be snapshotted; `fw_cfg_io` `x-lock` turns fw_cfg's ports off until reset once the firmware selects key 0x7f4c; on stealth machines AMI's ACPI names for the board's PCI devices, motherboard resources instead of QEMU's containers and the LPC's legacy devices, `mch` `x-mchbar`, `usb-hub` `x-high-speed` (a USB 2.0 hub) and a new `x-mei` device (Intel MEI); `ide-hd` `x-sata-gen`/`x-ata-major`/`x-ata-minor`/`x-transport`/`x-form-factor`/`x-smart`/`x-smart-offline` and `ich9-ahci` `x-speed` (a real SATA drive's IDENTIFY and SMART data, an Intel PCH's AHCI); `tpm-tis` `x-vid`/`x-did`/`x-rid` and `x-manufacturer`/`x-vendor`/`x-fw1`/`x-fw2`/`x-revision`/`x-year`/`x-day` (a real chip's TIS ids, and what TPM2_GetCapability reports of the vendor, its algorithms and PCR banks, over swtpm's); x86 CPU `x-pm-*` (a stealth machine's power management): QEMU answers the power and thermal MSRs (the MSR filter now groups handlers into one range per 256-MSR window, past KVM's 16 ranges), CPUID gets EST, thermal monitor and leaf 6 bits, and the DSDT each CPU's `_PCT`/`_PSS`/`_PPC`. Fixes QEMU giving the first SMBIOS port table the BIOS table's handle. All off by default. |
| `0004-ich9-apm-no-smm.patch` | A write to the APM control port (0xb2) raises no SMI on a machine without SMM (qemux's default): QEMU injected one (KVM_SMI) into a VM with no SMRAM or handler, and the host's KVM then failed the whole VM (EIO on every vCPU; Linux's `dell-smm-hwmon`, loaded on Dell DMI strings, does that write). |
| `0005-tcg-svm-virtual-interrupts.patch` | Lets the Windows hypervisor, and so VBS, run under TCG (`accel=tcg`), which emulates AMD's SVM: a write to CR8 changed the pending virtual interrupt without QEMU's lock and aborted it, and a virtual interrupt was taken when its priority only equalled the TPR, so Windows' DPCs ran inside spin locks and boot hung; an interrupt whose delivery exits to the hypervisor is now reported as one, and once. No effect with KVM or HVF. |
| `ovmf/0001-ovmf-stealth.patch` | Not QEMU's: edk2 (OVMF) for stealth VMs. Boots with an Intel host bridge id other than Q35's; drives QEMU's VGA under another id and passes the monitor's EDID to the OS (EFI EDID protocols); finds the boot disk on the onboard AHCI whatever its id; no shell, BootManagerMenuApp, "EFI Firmware Setup" entry, logo or BGRT; firmware vendor "American Megatrends". Locks fw_cfg at ExitBootServices (a no-op on stock QEMU). Keeps only the TPM's SHA1 and SHA256 PCR banks. MMCONFIG (PCIEXBAR) base and size are build options (`-D QFA_PCIEXBAR`/`QFA_PCIEXBAR_SIZE`; 64 MB programmed as such), and the 32-bit PCI window goes above MMCONFIG when it is at the bottom of the hole below 4 GB; the image has three builds (0xE0000000, 0xF8000000/64 MB, 0x80000000), one per chipset family. Built with Secure Boot; `images/qemu/sbvars.sh` makes a variable store per OEM, with Secure Boot on and off. |
| `qga/0001-qga-neutral.patch` | Not for qfa's QEMU: qemu-ga for Windows, cross-built by `images/qga/Dockerfile` for the windows-11-stealth image. The service is "Platform Health Service" (`PlatformHealth`, `phsvc.exe`), with its own version resource and no icon, event source, state folder, config and pid file names; the build renames what still says QEMU in the exe (assertion paths, the default device path) and checks that none is left. |

The image also adjusts seven things in `qemux/qemu`'s scripts, each opt-in
(the build fails if a qemux update moves the code): `QFA_ARGS_FILE`
appends arguments that contain spaces (one per line) to QEMU's command
line, `BALLOON=N` drops the virtio balloon, `SMBIOS_HOST_SERIAL=N`
stops qemux from copying the host's product serial into the guest's
SMBIOS, which it otherwise does for every VM, and `SATA_ONBOARD=Y` puts
SATA disks on the ports of Q35's onboard AHCI (00:1f.2) instead of an AHCI
controller each, and `QFA_OVMF_CODE` names the UEFI firmware's code file
(stealth VMs: `OVMF_CODE_4M.qfa.fd`, qfa's OVMF, built in the image from
edk2 with `patches/ovmf/*.patch` and SMM, so stealth VMs run with
`SMM=Y` and a secure pflash: Secure Boot's authenticated variables are
verified in SMM, as on a real board; without SMM OVMF verifies them in its
runtime variable driver, whose OpenSSL keeps unconverted boot-time
pointers, and Windows bugchecked (0x1E) whenever its Secure Boot servicing
task touched db/KEK), and `QFA_OVMF_VARS` its variable store
template (`OVMF_VARS_4M.qfa-<oem>[-sb].fd`), and `QFA_EARLY_ARGS` comes
before qemux's devices on QEMU's command line (the PCIe root ports, which
a stealth VM's NIC goes behind).

Agents can change the emulator too (a device model to exercise a driver, a
fix, instrumentation): `build_qemu` builds a QEMU source tree from a
workspace, or without `src` the bundled version, with qfa's patches and
optionally more patch directories, offline and incrementally; `vm_create`
with `qemu_build` runs a VM on the result (bind-mounted over the image's
binary; forks and replays of the VM keep it).
