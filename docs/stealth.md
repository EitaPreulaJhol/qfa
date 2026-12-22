[qfa](../README.md) › Looking like real hardware: stealth and CPU profiles

# Looking like real hardware: stealth and CPU profiles

For malware analysis and anything else that checks whether it runs in a VM,
`vm_create stealth=true` hides what only virtual machines have, and
`cpu=<profile>` presents a real processor instead of the host's. The
`windows-11-stealth` image goes further: no virtio device or software in
the guest at all.

> [!IMPORTANT]
> Stealth is for security research and testing on systems and software you
> own or are authorized to examine: malware that refuses to run in a VM,
> drivers that check their hardware. It is not meant for getting around
> anti-cheat, licensing or fraud checks, issues asking for that will be
> closed, and nothing here promises that a VM goes undetected.

```sh
bin/qfa call vm_cpu_profiles '{}'
bin/qfa call vm_create '{"image":"windows-11-stealth","name":"sample"}'
bin/qfa call vm_create '{"image":"windows-11-dbg","name":"sample","stealth":true,"cpu":"haswell-i7-4790"}'
```

A **CPU profile** is a real part: its brand string, family/model/stepping,
its generation's instruction set (QEMU's model of the microarchitecture
with `enforce`, so a host lacking one of its instructions fails the VM
instead of silently dropping it), its cores and threads (all of them unless
`cpus` is given, as far as the host's threads go) and caches. Under KVM a
guest gets at most the host's instructions and its vendor: a host runs the
profiles of its vendor and generation or older. On a Broadwell-EP Xeon that
is Westmere through Broadwell; AMD profiles need an AMD host. And the guest
measures the host's TSC frequency (there is no TSC scaling before Skylake):
Windows reports 3193 MHz for an "i7-4790 @ 3.60GHz" on a 3.2 GHz host. So
there are profiles at common clocks, and `vm_cpu_profiles` says which run
here (`runs_here`), which match the host's clock (`matches_host_clock`),
how many vCPUs each gets and which a stealth VM picks without `cpu`
(`stealth_default`: a desktop part at the host's clock, on this host the
i5-4570). `cpu` works with or without stealth.

| Profile | Part | Cores/threads |
|---|---|---|
| `westmere-i7-970`, `westmere-i7-980x` | Core i7 970 (3.20 GHz), 980X (3.33) | 6/12 |
| `sandybridge-i7-2600`, `sandybridge-i7-3930k` | Core i7-2600 (3.40), i7-3930K (3.20) | 4/8, 6/12 |
| `ivybridge-i5-3470`, `ivybridge-i5-3570` | Core i5-3470 (3.20), i5-3570 (3.40) | 4/4 |
| `haswell-i5-4570`, `haswell-i7-4790` | Core i5-4570 (3.20), i7-4790 (3.60) | 4/4, 4/8 |
| `haswell-xeon-e5-2667v3`, `haswell-xeon-e5-2680v3` | Xeon E5-2667 v3 (3.20), E5-2680 v3 (2.50) | 8/16, 12/24 |
| `broadwell-i7-5775c`, `broadwell-xeon-e5-2690v4` | Core i7-5775C (3.30), Xeon E5-2690 v4 (2.60) | 4/8, 14/28 |

**Stealth** changes, with qfa's QEMU patch `0003-stealth-ids.patch`:

| Trace | Becomes |
|---|---|
| CPUID hypervisor bit, `KVMKVMKVM` leaf, Hyper-V enlightenments | gone (`-hypervisor,kvm=off`; stealth implies `no_hyperv`) |
| QEMU's caches in CPUID leaves 4 and 2 (4 MB of L2 per core, 16 MB of L3, whatever the model) | the part's L2 and L3 sizes and ways (an i5-4570: 256 KB 8-way, 6 MB 12-way) |
| the host's CPU, 2 vCPUs, 4 GB | a real part (by default one at the host's clock) with its cores and threads, 8 GB (16 for workstations) unless `ram` is given |
| SMBIOS "QEMU", "Standard PC (Q35 + ICH9, 2009)", the VM bit of the BIOS characteristics | a real machine of the CPU's era: Dell OptiPlex/Precision, HP EliteDesk/Compaq/Z workstation, Lenovo ThinkCentre or a home-built ASUS board; BIOS vendor, version and date, service tag/serials, UUID (Dell's spell DELL and the tag), board, chassis, OEM strings |
| SMBIOS processor and memory "unknown": no caches, socket, voltage, external clock; memory type "RAM", widths unknown | the part's socket, family, 100 MHz clock, voltage, characteristics and L1/L2/L3 cache tables; DDR3 or DDR4 modules of a real part number, widths, voltage, ranks |
| QEMU's memory map: RAM below 4 GB up to 2 GB (2.75 GB on small VMs), MMCONFIG at 0xE0000000 (256 MB) and the 32-bit PCI window below it on every machine; SMBIOS one "DIMM 0" of exactly the VM's RAM, which the OS sees whole | the board's: client boards (Q67, Q77, Q87, Z97) RAM up to 0xDF800000 and MMCONFIG at 0xF8000000 (64 MB, buses 0-63), X58 and X79 3 GB and 0xE0000000, Xeon E5 boards (C612, X99) 2 GB and 0x80000000 with the PCI window above it; the board's slots (Dell and HP DIMM1..n, AMI's ChannelA-DIMM0, Asus' DIMM_A1) holding 8 GB modules (4 GB when the RAM is not a multiple of 8), one per channel first, each with its own serial, the empty ones as AMI lists them, and the board's maximum capacity; the OS sees 40-136 MB less than installed (what the firmware takes: TSEG, the ME's, the integrated graphics') |
| no SMBIOS ports, slots, sensors, fans, language, onboard devices (empty `Win32_PortConnector`, `Win32_SystemSlot`, `Win32_Fan`, `Win32_TemperatureProbe`, `Win32_CacheMemory`...) | USB, network, video, audio and COM ports (PS/2 on older boards), PCIe slots (the hotplug root ports), CPU temperature and voltage probes, CPU and system fans, BIOS language, onboard video, SATA and LAN |
| qemux copying the **host's** product serial into every guest's SMBIOS | not copied |
| ACPI: WAET table, fw_cfg's `QEMU0002` device, pvpanic's `QEMU0001`, BOCHS/BXPC ids, FADT hypervisor vendor, `_UID`s "CPU Hotplug resources" & co. | gone or numeric; tables from the OEM (`DELL CBX3`, `HPQOEM SLIC-BPC`...) created by "AMI " |
| virtio-scsi disk "QEMU HARDDISK", serial `QM00001` | SATA (AHCI) disk of a real model (Samsung, WD, Seagate, Crucial, Intel SSDs), its firmware, a serial in the maker's format and the model's capacity (sparse) |
| QEMU's SMART data (7 attributes: 1 power-on hour, 0 power cycles, 31 °C; self-tests at hour 0x1234) and IDENTIFY data (ATA-6, UDMA5, no SATA words, WWN or integrity word, TRIM on every disk); AHCI 1.0 at 1.5 Gb/s | the model's SMART attributes, flags, thresholds and self-test times (after smartctl reports) for a life of its own (power-on hours, which advance while the VM runs, power and load cycles, temperatures, data written), which Windows' `Get-StorageReliabilityCounter` reports; a SATA drive's IDENTIFY data: the model's ATA and SATA versions, UDMA6, security frozen, the maker's WWN, form factor, the integrity word, 4 KiB physical sectors and no TRIM on a hard disk; AHCI 1.3 at the chipset's 6 Gb/s (ICH10R 3) |
| virtio-net, `52:54:00` MACs | Intel e1000e with an OUI of the OEM (also the KDNET NIC) |
| virtio RNG, virtio balloon, pvpanic, vmcoreinfo, qfa's virtio-serial for kd's console | gone |
| Q35's ICH9 southbridge (2007): LPC 2918, AHCI 2922, SMBus 2930; a second AHCI controller at 00:0a.0 for the disk; VGA at 00:01.0, xHCI at 00:03.0 | the board's chipset (X58/ICH10R, Q67, X79, Q77, Q87, Z97, C612 or X99): its LPC, AHCI, SMBus, HD Audio, root port and xHCI ids; the disk on the chipset's AHCI (00:1f.2, port 0), graphics at 00:02.0, xHCI at 00:14.0 as on Intel boards |
| no Intel ME, no EHCI controllers, no keyboard; NICs on the root complex (00:01.0) | the chipset's ME interface (HECI, 00:16.0) with a working ME (firmware status, HBM handshake: Linux's `mei_me` comes up; Windows lists it without a driver, as without Intel's chipset INF), EHCI #1/#2 (00:1d.0, 00:1a.0) with Intel's rate matching hubs (8087:8000/8008...; ICH10R: UHCI companions), the OEM's USB keyboard (Dell KB212, HP KU-0316, Logitech K120), mouse and keyboard at full speed; the NICs behind root ports 5 and 6 |
| no TPM, or swtpm's (manufacturer "IBM", TIS ids 1014:0001, all of libtpms' algorithms, four PCR banks) | the TPM 2.0 its workstation got from its OEM's TPM 1.2 to 2.0 update: Dell Precision T5810/T7810 a Nuvoton NPCT650 (NTC, 1.3.2.8, TIS 1050:00fe), HP Z440/Z640 an Infineon SLB9665 (IFX, 5.62.3126.0, TIS 15d1:001b), spec 1.16, SHA1 and SHA256 banks and a 2014 chip's algorithms (Windows' Get-Tpm and tpmtool, Linux's `tpm_tis`); the other systems none (a TPM 1.2 at most, or an empty header) |
| ACPI: PCI devices named `S<devfn>` (`S10`, `SF8`...), QEMU's resource containers as "Extended IO Bus" (`PNP0A06`), `DRAC`, no legacy devices under the LPC bridge; no MCHBAR | AMI's names (`GFX0`, `XHC`, `HECI`, `EHC1`, `HDEF`, `RP01`, `LPCB`, `SAT0`, `SBUS`, `PXSX`), motherboard resources (`PNP0C02`, `PDRC`, `LDRC`), the PIC, timer, DMA controller, speaker, FPU and firmware hub; MCHBAR at 0xfed10000 |
| no sound device | HD Audio at 00:1b.0 with the board's Realtek (or ADI) codec and its subsystem: Windows has speakers and line in |
| no ACPI thermal zone (`MSAcpi_ThermalZoneTemperature` "not supported", no `/sys/class/thermal`) | `\_TZ.THRM`, 37–40 °C, changing every couple of seconds |
| `qemu-xhci` (Red Hat 1b36:000d), "QEMU USB Tablet" 0627:0001 with a serial | NEC xHCI, Logitech "USB Optical Mouse" 046d:c077, no serial |
| PCIe root ports Red Hat 1b36:000c; every device's subsystem Red Hat 1af4:1100 | Intel 8c10; the OEM's subsystem (Dell 1028, HP 103c...) |
| firmware: OVMF's host bridge check (Q35's 8086:29c0 "82G33/G31/P35/P31 DRAM Controller"), "EDK II" vendor, boot entries "EFI Internal Shell", "EFI Firmware Setup", "BootManagerMenuApp", a TianoCore or QEMU boot logo (and its ACPI BGRT), no `SecureBoot` variable | qfa's OVMF (`patches/ovmf`): the CPU's host bridge (Haswell 0c00, Broadwell-EP 6f00, X58 3405...), "American Megatrends", only the OS's and the disk's boot entries, no logo or BGRT |
| Secure Boot: no `SecureBoot` variable, or in setup mode with no keys | the OEM's PK ("Dell Inc. Platform Key", "HP UEFI Secure Boot 2013 PK Key"...) and KEK, Microsoft's 2011 and 2023 KEK and db certificates, `SetupMode` 0; enforced on Windows (`Confirm-SecureBootUEFI` True), off on Linux (`secure_boot` chooses) |
| KVM's paravirtual MSRs (kvmclock, steal time, PV EOI at `0x4b564d00`-, the old `0x11`/`0x12`) still answer with KVM's CPUID leaves hidden | they fault, as on a real CPU (`kvm-pv-enforce-cpuid`) |
| option ROMs behind the PCI ROM BARs: QEMU's VGA BIOS, iPXE on the NICs | none (OVMF drives both devices itself) |
| fw_cfg's I/O ports (0x510: signature "QEMU"; 0x514: "QEMU CFG"), there even without its ACPI node | off once the OS runs (patch 0003's `x-lock`, which qfa's OVMF triggers at ExitBootServices): they read as nothing, until the next reset (snapshots keep it off) |
| KVM's power MSRs: `IA32_PERF_STATUS` always `0x40000003e8`, `PLATFORM_INFO` with no ratios, RAPL energy stuck at 0, no SMIs; thermal MSRs fault; microcode revision 1; no EST/TM/TM2/ACPI/PBE or thermal and power bits in CPUID leaf 6 | the part's: base, minimum and turbo ratios, TjMax, TDP and power limits, RAPL energy (package, cores, graphics or DRAM) and core and package temperatures that follow how busy the vCPUs are, SMIs, P-state requests, its last microcode (i5-4570: 0x28); CPUID and `MISC_ENABLE` as on the part, so Linux runs `acpi-cpufreq`, `coretemp` and `intel_rapl` |
| no CPU performance states (Windows: "Performance state type: None") | `_PSS` per CPU as the board's firmware has it (turbo, then base down to the lowest ratio, Intel FFH): Windows and Linux scale the clock (800–3201 MHz on an i5-4570) |
| no invariant TSC (CPUID 80000007 EDX[8], which every CPU of the profiles has; Linux's `nonstop_tsc`) | invariant TSC at the host's frequency, which QEMU keeps fixed so snapshots still work (patch 0003's `x-tsc-frequency-host`) |
| the VGA's QEMU id 1234:1111 | on Windows the CPU's graphics (HD Graphics 2000/2500/4600, Iris Pro 6200) or, for a CPU without, a card of the era (GeForce GTX 460/660, Quadro K620), driven by Windows' basic display driver as on a PC without the vendor's driver; Linux keeps 1234:1111 (i915 or nouveau would take the others) |
| the monitor "RHT QEMU Monitor" (or none), 1280x800 | the OEM's monitor of the era (Dell P2414H, HP E231, Lenovo T2324p, ASUS VS248): EDID maker, model, serial, date and size; 1920x1080 |

The identity derives from the VM id, so it survives restarts, and forks keep
their source's.

**windows-11-stealth** (`images/windows-11-stealth/build.sh <QFA_ROOT>
[account]`, from windows-11-dbg through a running qfa-server, ~15 minutes)
is Windows without the traces an image accumulates: no virtio drivers,
services, programs or driver store packages, no QEMU guest agent or Spice,
no device entries of the virtual hardware it was installed on, no SDK
debuggers, test signing and kernel debugging off, a `DESKTOP-XXXXXXX`
computer name, an account other than `Docker` (default `mike`, password
`admin`, its profile folder renamed) with a few documents; on its first
boot each VM forgets the devices of the machine the image was made on
and reinstalls its NIC and audio unnumbered (a startup task that then
deletes itself, done about two minutes after boot), so `Enum\PCI` holds
only its own board's. The guest agent
is qfa's own build of qemu-ga (`images/qga`, `patches/qga`): the
"Platform Health Service" (`PlatformHealth` service, `phsvc.exe` in
`Common Files\Platform Health`), with no QEMU in its version resource,
strings, icon, event source or state folder, on COM1
instead of a virtio-serial port, so its VMs have no virtio device at all
(the image's `"agent": "isa-serial"`); its VMs are always stealth (its
`"stealth": true`). `kd_configure` turns kernel debugging back on (which a
sample can see) and finds the KDNET NIC without the debugging tools.
Requests to an agent on COM1 go in pieces of at most 3000 bytes (the
guest's serial driver drops what its 4 KB buffer does not hold):
`guest_file_write` writes about 30 KB/s (2 MB in a minute) and a long
PowerShell `-Command` runs from a temporary script file. To make another
such image, `image_create_from_vm` takes `stealth` and `agent`.

What stays: with other images, their virtio-serial guest agent and
whatever they installed; the VGA is QEMU's underneath its ids (its BARs
and bochs registers; a discrete card sits at 00:02.0, not behind a root
port); on Linux, the VGA's 1234:1111; timing: a CPUID (or any
instruction that exits to KVM) takes ~2300 TSC cycles where a real CPU
takes ~100-200, which hiding needs KVM itself to rewind the guest's TSC
on each exit (a host kernel patch, outside what QEMU controls); the
OEM's PK and KEK are qfa's own certificates (made at each image build),
not the OEM's, and `dbx` is empty, as before a machine's first dbx
update; no idle states beyond C1 (deeper ones need MWAIT in
the guest, which either spins a host core or needs dedicated cores) and
no APERF/MPERF (CPUID 6 ECX[0]), so Windows' "% Processor Performance"
is the requested state; the uncore PMU's MSRs (`0x391`...) fault, which
Linux's `intel_uncore` logs; the ME has no clients (no MKHI: firmware
version 0.0.0.0, no AMT); the TPM has no EK certificate (a real chip's,
signed by its maker, is in its NV: Windows logs event 1040, "not expected
to pass attestation") and reports libtpms' PC Client profile version; the disk has no general
purpose logs (no READ LOG EXT: device statistics, SATA phy counters) or
SCT commands, and of its SMART counters only power-on hours move (not
data written, power cycles or temperature); the SMBus controller
has no driver (as on a real PC without Intel's chipset INF); phsvc.exe is
unsigned (an OEM's service would be signed); Windows' event logs keep the
original install's history; and uptime and usage history are those of a
fresh VM. A stealth VM has no `guest_panicked` event (no pvpanic), no
Windows `vmcoreinfo` (kd_dump on the target still works, through kd),
cannot be a kd or kd_dump debugger VM, needs `secure_boot=false` for
`kd_configure` (Windows refuses `bcdedit /debug` under Secure Boot), and cannot use `hv_syndbg` or
record/replay. Moving an existing Windows image from virtio-scsi to SATA
needs Windows' AHCI driver enabled at boot (it is in the Windows 11 images
qfa builds).
