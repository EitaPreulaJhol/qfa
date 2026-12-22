# qfa: QEMU for Agents

Disposable QEMU/KVM VMs for low-level Linux and Windows kernel and driver
work, controlled by agents over MCP. VMs run in
[qemus/qemu](https://github.com/qemus/qemu) containers; qfa adds the agent
control plane: copy-on-write disks, sub-5-second snapshot restore, crash
detection, serial/guest-agent access and an audit log.

See [docs/PLAN.md](docs/PLAN.md) (in Portuguese) for the design and roadmap.

> [!WARNING]
> **Experimental.** qfa is a personal project, without releases or a stable
> API. The macOS (HVF) path was tested live only on an Intel Mac with
> Debian 13. The Linux (KVM) path has not been run end to end since VMs also
> learned to run without Docker; if it breaks, please open an issue. Access
> control is off by default: keep the server on localhost, or read
> `deploy/.env.example` before you expose it.

## Quick start

Requirements: Linux host with KVM (`/dev/kvm`) and Docker. Everything,
including Go builds, runs in containers. On a Mac, see [macOS](#macos-hvf).

```sh
cp deploy/.env.example deploy/.env       # set QFA_ROOT (absolute path)
mkdir -p "$QFA_ROOT/images"
# a base image: any qcow2 with console=ttyS0 works, e.g. Debian's nocloud image
curl -Lo "$QFA_ROOT/images/debian12.qcow2" \
  https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.qcow2
echo '{"os":"linux","description":"Debian 12 nocloud (root, no password)"}' \
  > "$QFA_ROOT/images/debian12.json"

make up                                   # builds images; starts qfa-server + docker-socket-proxy
claude mcp add --transport http qfa http://127.0.0.1:7700/mcp
```

Open <http://127.0.0.1:7700/> to watch and drive the VMs (see [Web UI](#web-ui)).

### A VM from nothing

**New VM** in the web UI: pick a system (Debian, Ubuntu, Fedora, Rocky, Arch),
press Create. qfa downloads the distribution's cloud image the first time
(checksum verified), creates the VM, waits for its first boot and shows how
to sign in. **All options** is the full wizard (ISOs, Windows, stealth,
kernels). Agents make the same call:

```sh
bin/qfa call os_catalog
bin/qfa call vm_quick_create '{"os":"debian-13","name":"web","packages":["nginx"],"wait":600}'
# -> task {step: ready, result: {vm_id, guest_agent: true, ...}}
```

People and agents hand over to each other: the New VM page turns a task into
a prompt for an agent, and **Hand to an agent** on a VM's page does it for a
VM that exists (MCP prompts `new-vm` and `use-vm`).

### macOS (HVF)

KVM does not exist on macOS, and Docker's Linux VM has no access to HVF. There
qfa-server runs on the Mac itself and each VM is a QEMU process with
`-accel hvf` (`QFA_RUNTIME=native`, the default on macOS).

```sh
brew install qemu          # Intel Macs: sudo port install qemu
make mac                   # builds with Docker, then runs the server; data in ~/qfa
```

`QFA_ROOT` must be on APFS (exFAT and network volumes have no unix sockets).
`QFA_QEMU_BIN` picks another QEMU, `QFA_ACCEL=tcg` turns HVF off.

What differs from Linux, and is refused with a reason rather than ignored:

| | macOS |
|---|---|
| Networks | `nat` and `none`. No `isolated`, no VM firewall: with `nat` the guest also reaches the Mac and its networks |
| Guests | Linux. No Windows, stealth, CPU profiles, record/replay or custom QEMU builds |
| gdb | HVF stops the guest and reads registers and memory, but cannot step or break: create the VM with `accel=tcg` for that. gdb itself is a separate install (`brew install gdb`, `sudo port install gdb`) and needs no code signing here |
| Apple Silicon | qfa's guests are x86-64, so they are emulated (slow); HVF only runs arm64 guests there |

CLI (built with `make build`):

```sh
bin/qfa tools
bin/qfa call vm_create '{"image":"debian12","wait_for_serial":"login: ?$"}'
bin/qfa call serial_send '{"vm_id":"<id>","text":"root","expect":"# $"}'
bin/qfa call snapshot_create '{"vm_id":"<id>","name":"pre-load"}'
bin/qfa call events_wait '{"vm_id":"<id>","types":["crash"],"timeout_s":60}'
bin/qfa call snapshot_restore '{"vm_id":"<id>","name":"pre-load"}'
```

### Profiles: standard setups

Agents start from a **profile** instead of assembling a VM field by field, so
every session begins from the same, known state. `vm_create profile=NAME`
builds the whole setup in one call (kernel, network, debugger VM with kd
attached, VBS, snapshot `clean`) and returns when it is ready, with the
playbook of next steps in `profile.next`:

| Profile | Setup | Ready in |
|---|---|---|
| `linux-module` | `debian12-dbg`, newest `kasan` kernel build, no network, snapshot `clean` | ~20 s |
| `linux-fault` | the same with the `faults` preset (for `fault_inject`) | ~20 s |
| `linux-net` | `kasan` kernel, `isolated` network (for `net_capture`, `device_add` NICs) | ~20 s |
| `windows-driver` | `windows-11-dbg` target + debugger VM, kd over kdcom attached, snapshot `clean` | ~2.5 min |
| `windows-kernel-debug` | the same over KDNET (target without Hyper-V enlightenments, ~13x faster kd) | ~3 min |
| `securekernel` | VBS target (nested VT-x, VBS running), kd attached, `securekernel.exe` located with symbols, snapshot `clean` | ~6 min |
| `bisect` | defaults for `kernel_bisect profile=bisect` (image, `kasan` preset, timeouts) | — |

```sh
qfa call vm_profiles                       # the profiles and their playbooks
qfa call vm_create '{"profile":"linux-module","name":"ext4-uaf"}'
# -> vm {id, profile, kernel_build}, profile {setup, snapshot: "clean", next: [...]}
```

Fields given with the profile override it (`ram`, `cpus`, `kernel`,
`network`, `ttl`...). Linux profiles boot the newest successful kernel build
with their preset; without one, `vm_create` says which `build_linux_kernel`
to run. If a step fails, the VMs it created are destroyed and the error lists
the steps that ran.

Custom profiles, or changes to the built-in ones, are JSON files in
`$QFA_ROOT/profiles/` (one per file, same fields as `vm_profiles` shows):

```json
{"name": "team-net", "os": "linux", "image": "debian12-dbg", "kernel_preset": "kasan",
 "network": "isolated", "ram": "8G", "wait_for_serial": ":~# $", "snapshot": "clean",
 "next": ["net_capture start", "..."]}
```

The MCP server also offers the conventions to the agents: the resource
`qfa://guide` (profiles, naming, snapshots `clean`/`pre-load`, networks, which
debugger connects to what) and one prompt per profile (argument `task`) with
its playbook. The profile a VM came from shows in `vm_list`, the web UI and
the session timeline.

### VM lifecycle

Besides `vm_create` and `vm_destroy`, agents can power-cycle a VM without
losing it:

| Tool | What it does |
|---|---|
| `vm_reboot` | Orderly reboot: the guest agent asks the guest to reboot (services stop, disks flush); returns when QEMU sees the reset. Needs a running guest agent. |
| `vm_reset` | The reset button: QEMU restarts the machine at once, without the guest's knowledge. Works on a hung or panicked guest; a paused VM runs again. |
| `vm_stop` | Powers the VM off (ACPI, killed after 30 s; `force` kills it at once) and keeps its disk and snapshots. |
| `vm_start` | Boots a stopped VM again from its disk (a cold boot). |
| `vm_reconfigure` | Changes a stopped VM's RAM, vCPUs, network or CPU profile (`cpu=host` for the host's): its container is made again from the VM's settings (same disk, firmware variables, snapshots and stealth identity; a stealth VM's SMBIOS memory devices and NIC follow). `start=true` boots it afterwards. |

`vm_start`, `vm_reset` and `vm_reboot` can wait for the guest to be back:
`wait_for_serial` (a regex such as `login:`) or `wait_for_agent` (for
guests without a serial prompt, such as Windows). Record/replay VMs cannot
be restarted, and a replay cannot be reset or rebooted. The web UI has the
same actions.

### Networks

`vm_create network=` picks what the guest can reach:

| Network | The guest reaches |
|---|---|
| `none` (default) | nothing: no NIC |
| `isolated` | the internet only. A firewall in the VM's container rejects the host, the LAN and every private, link-local, CGNAT and multicast range (the guest sees "No route to host"); DNS goes only to the container's resolvers. For downloads in guests running untrusted code. |
| `nat` | anything the host can reach, the host's own services and the LAN included |

`vm_reconfigure network=` changes it later (the VM stopped). `vm_network`
lists a VM's NICs (name, model, MAC, link) with the guest's interface and
addresses for each (from the guest agent), and `link=down|up` unplugs or
plugs a NIC's cable on a running VM (the guest sees the carrier change;
qfa keeps the state, QEMU does not report it, and a boot plugs every cable
back in).

The `isolated` rules are installed before QEMU starts and fail closed: if
they cannot be, the VM is not created. A host with a public address on its
own interface is reachable through that address; put such hosts behind
their own firewall.

### Looking like real hardware: stealth and CPU profiles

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

### Limits, lifetimes and cleanup

qfa refuses work that would overload the host, with an error naming what
is in use and what to stop (`system_status` shows the same):

| Variable | Default | Limits |
|---|---|---|
| `QFA_MAX_VMS` | 16 | VMs, running or stopped |
| `QFA_MAX_RAM_MIB` | 75% of the host's RAM | RAM of running VMs (`vm_create`, `vm_start`, all the clones of a `vm_fork` or `repro_run` up front) |
| `QFA_MAX_CPUS` | 2x the host's CPUs | vCPUs of running VMs |
| `QFA_MAX_BUILDS` | 2 | builds running at once; more wait in state `queued` |
| `QFA_MIN_FREE_GIB` | 20 | free space kept on `QFA_ROOT`'s filesystem: VMs, snapshots, fork states, memory dumps (sized as the VM's RAM) and builds (~5 GiB) are refused below it |

`0` disables a limit. VMs expire: after `QFA_DEFAULT_TTL` (24h) a VM is
stopped (event `expired`), and `QFA_TTL_GRACE` (24h) later destroyed.
`vm_create ttl=` sets another lifetime (`none`: no expiry), `vm_ttl`
extends it or pins the VM (pinned VMs never expire); in the web UI, **Keep**
and **+24 h** on a VM's page. VMs created before lifetimes existed have
none.

`gc` frees disk: builds (kernels, modules, drivers, QEMU) and bisections
finished more than `older_than` ago (default `QFA_GC_AGE`, 7d), and object
directories no remaining build uses. It keeps builds a VM boots or runs
on, modules' kernels, running work, and the latest successful build of
each source tree and configuration. It is a dry run unless
`dry_run=false`. The server runs it every `QFA_GC_INTERVAL` (6h) and when
free space drops below twice the floor (`QFA_GC_AGE=off` disables that);
the web UI's **Clean up old builds…** previews and runs it. VM directories
without a VM are only reported (they are listed under Leftovers).

The compose file's health check calls `qfa-server healthcheck`, which asks
`/healthz`: Docker through the proxy, the VM image, `QFA_ROOT` writable and
above the free-space floor (HTTP 503 and the failing check otherwise).

### Web UI

`http://127.0.0.1:7700/ui/` (the server's own port) shows what the VMs and
the agents working with them are doing. It follows DeepLook's visual model
(the HP Service Manager look): a blue top bar with host usage and a "Go to"
field (Ctrl+K), a flat navigator (Overview, New VM or ISO deploy, Storage,
Network, Tasks, Agent activity, Tools, Builds: no folders; the VMs and builds are listed in their
pages, and a VM's page opens in a tab of its own), document tabs for the open pages, and record pages whose
parts sit in tabs (arrow keys move between them; each page remembers its
tab for the session). It follows the system's light or dark
theme; the button in the top bar switches to the other one, and switching
back to the system's returns to following it. The pages:

- **Storage:** *Images* (new VM, copy, rename, describe, delete; which
  VMs use each), *ISOs*, *Backups* (restore, delete; also of destroyed
  VMs) and *Usage* (what each kind of content takes).
- **Network:** every VM's mode, addresses, MACs, forwarded ports and
  firewall state.
- **Tasks:** long operations with their progress and logs (stop a running
  one), and the host's usage graphs.
- **Overview:** tabs *Virtual machines* (with **New VM…**, **Deploy from
  ISO…**, and bulk actions on the selected VMs: start, stop, force stop,
  destroy, and *Set network*, which stops, changes and starts the running
  ones), *Host and limits*, *Leftovers* and *Latest builds*.
- **New VM:** a wizard, as Proxmox's *Create: Virtual Machine*. Its steps
  are *General*, *OS*, *System*, *Hardware*, *Network*, *Cloud-Init* and
  *Confirm*; a step appears only when it applies.
  - A VM is made from an image, or from an installation ISO: the OS step
    holds the ISO store (upload, download from a URL, delete), and qfa
    installs the ISO, saves the disk as an image and makes the VM from it.
  - Fields are filled in from the image or the ISO and from what qfa's
    limits leave.
  - Only the common settings show. *Advanced* adds the rest: setup
    profiles, CPU profile, Secure Boot, VBS, kernel and QEMU builds,
    cloud-init packages and commands, the Windows install's debugging
    options. The choice is remembered.
  - *Confirm* lists everything before anything is created; in advanced
    mode it also shows the `vm_create` call.
- **VM:** actions and a summary line, then tabs *Display and console*,
  *Events*, *Agent activity* (the VM's own tool calls), *Debug*,
  *Graphs* (CPU, memory, network, disk; last hour, day or week),
  *Snapshots*, *Backup* (back up now, schedule, restore), *Hardware* (CPU profile, RAM, vCPUs; disks: grow, add,
  remove; the CD drive: insert and eject while running, boot order;
  hot-plugged test devices), *Network* (NICs, addresses, cable, traffic
  capture, network mode, forwarded ports), *Firewall* (policies and
  rules, applied live), *Cloud-Init* (user, keys, packages, commands), *Options* (name, notes, tags, autostart,
  protection, lifetime, clone, save as image) and *Tools*. Changes that
  need the VM stopped stop and restart it after asking. An ISO VM shows its deploy's state, with *Finish
  deploy now*.
- **Agent activity:** every tool call, filterable by tool, VM and errors.
- **Tools:** every MCP tool, in tabs by area (Windows kd, gdb and memory,
  snapshots, tracing, devices, guest, VM lifecycle, builds, system).
- **Builds:** every build, with kernel, source and error.

In detail:

- **VMs:** each VM's state (running, paused, guest-panicked, record/replay,
  gdb or kd attached), and its CPU and memory use. The header shows host
  load, memory and free disk under `QFA_ROOT`.
- **Display:** live, through noVNC. QEMU serves VNC on unix sockets in the
  VM's run dir (`vnc.sock` for plain RFB, `vnc-ws.sock` as a WebSocket), and
  the UI proxies the WebSocket. It opens view-only; untick that to type and
  click, or send Ctrl+Alt+Del. VMs created before this feature show a
  screenshot every 3 s. Record/replay VMs have no display.
- **Serial console:** streamed live, with a line input and Ctrl-C.
- **Starting VMs:** while a VM's container runs but qfa is not attached
  to QEMU yet, it shows as *starting*, and the display and console open
  when QEMU answers.
- **Stopped VMs:** a VM whose container is not running shows as *stopped*:
  its page says so, and the display, serial console and VM actions are off
  (Destroy stays). They come back on their own when the VM runs again.
- **Events:** crashes, oopses, lifecycle and debugger events, as they happen.
- **Actions:** start, stop, force stop, pause, resume, reset, screenshot
  and destroy; stop, force stop and destroy ask first. *Stop* asks the guest
  to shut down and kills it after 30 s; *force stop* kills it at once (a hung
  guest, or an agent stuck on it). Both keep the disk, and *start* boots the
  VM again from it (a cold boot; record/replay VMs cannot be restarted). On
  the Overview, VMs can be selected for the same actions in bulk.
- **Leftovers (pruning):** the Overview lists VM containers qfa has no
  metadata for, and VM directories (disks) with no container, with their
  size; each can be removed after confirmation.
- **Agent activity:** every MCP tool call as it starts and finishes, with
  its arguments, result (shortened) and duration. Each VM page lists its
  own calls. Actions taken in the UI appear there too, as `ui:<action>`
  in session `web-ui`.
- **Tools:** each tool opens to a form built from its input schema
  (required arguments first, `vm_id` fields suggest the VMs; a list is one
  item per line), runs it and shows the result: a debugger's or command's
  output as a console, images (`screen_capture`), the full JSON, and an
  *Open VM* link after `vm_create`. The UI calls the tools in process
  through an in-memory MCP session, so they go through the same handlers,
  limits and audit log as an agent's, and show in the activity feed in
  session `web-ui`. A tool marked destructive asks first. A call keeps
  running if the page is closed (up to 2 h). A VM page's *Tools* tab
  lists the tools that take a VM, with `vm_id` filled in.
- **Debug:** a console for the VM's debugger: the Windows kernel's kd, the
  Windows hypervisor's kd (`target=hypervisor`), or gdb. *Attach…* and
  *Configure the target…* are the `kd_attach`/`dbg_attach` and
  `kd_configure` forms; then Break, Go, Detach, quick commands (registers,
  stack, modules, `!analyze -v`) and a command line with history (↑/↓) and
  a wait. The state (broken, running) comes from the VM's kd sessions.
- **Snapshots:** the VM's snapshots, with create (optionally
  overwriting), restore and delete; restore and delete ask first.

Access: the UI accepts requests addressed to `localhost` or a loopback
address, or to a name listed in `QFA_UI_HOSTS` (comma-separated, for a
reverse proxy or tunnel). Anything else is refused, which stops a hostile
page from reaching it through DNS rebinding. Actions and the display
WebSocket must also be same-origin. When `QFA_TOKEN` is set, the UI asks
for it once and keeps it in an HttpOnly, SameSite=Strict cookie. With
`QFA_AUTH=users`, it asks for a user name and password instead (see *Users,
roles and API tokens*). Other sites
may link to the UI but not fetch, embed or post to it (Fetch Metadata), and
the page runs under a strict Content-Security-Policy: a per-request nonce
with `'strict-dynamic'`, Trusted Types required, no framing.

### Hardware, options, clones and storage

What Proxmox's web UI does by hand, as tools (and in the web UI: a VM's
*Hardware* and *Options* tabs, the *Storage* page):

| Tool | What it does |
|---|---|
| `vm_disk` | A stopped VM's disks: `add_gib` adds an extra disk (`virtio`, or `sata` on qfa's AHCI controller; stealth VMs `sata` only), `remove` deletes one, `resize_gib` grows the VM's own disk (`resize=0`) or an extra one. Disks only grow; the guest extends its partitions. |
| `vm_cdrom` | A CD/DVD drive (SATA): `drive=true` adds it (stopped VM), `iso` inserts an ISO of the store (at once on a running VM), `iso=""` ejects, `boot=true` boots from it before the disk (a rescue ISO). |
| `vm_options` | Name, notes, tags; `autostart` (qfa starts the VM when qfa starts, e.g. after a host reboot); `protected` (`vm_destroy` and expiry refuse to destroy it). |
| `vm_clone` | Full clone of a stopped VM: a copy of its disks (an overlay stays an overlay of the same base image) and of its settings, hardware, notes and tags, with an identity of its own (MACs, stealth serials) and no snapshots. The clone boots. |
| `image_manage` | Images: `list` (size on disk, last change, the VMs made from each), `delete`, `rename`, `copy`, `update` (description; `cloud_init`: a cloud image, so the New VM wizard offers cloud-init; imported images are). An image VMs are made from cannot be deleted or renamed. |
| `storage_status` | QFA_ROOT's disk: free space, qfa's reserve, and what images, ISOs, VM disks, builds, artifacts, caches and workspaces take; each VM's disks. |

Hardware changes make the VM's container again from its settings (as
`vm_reconfigure` does), so the VM must be stopped; the web UI stops a
running VM, changes it and starts it again after asking. Extra disks and
the CD drive go to QEMU through `QFA_ARGS_FILE` (qfa's QEMU container: not
a Windows ISO install in `dockurr/windows`). A template, in Proxmox's
sense, is an image: *Options → Save as image* (`image_create_from_vm`).

### Ports, firewall and cloud-init

| Tool | What it does |
|---|---|
| `vm_ports` | Forwards host ports to a stopped VM's guest ports (network `nat` or `isolated`), e.g. host 2222 to guest 22; bound to `127.0.0.1` unless `bind` says otherwise (`0.0.0.0`: reachable from the network). Docker publishes the VM container's port; the container forwards it to the guest. |
| `vm_firewall` | Filters what reaches the guest (`in`: forwarded ports, other containers) and what it sends (`out`): rules in order, the first match decides (`accept`, `drop`, `reject`; protocol, port, remote network), the rest follows the `in`/`out` policy; replies always pass. iptables in the VM container; changes apply at once, also while the VM runs. |
| `network_status` | Every VM's network: mode, container address, NICs and the guest's addresses, forwarded ports, the firewall's state. |
| `image_manage action=import` | Makes an image of a disk image by URL (a Linux cloud image: qcow2, raw `.img`, `.xz`), as a task. |
| `vm_cloudinit` | cloud-init for a cloud image's VM (also `vm_create cloud_init=…`): a user with sudo, password, SSH keys, hostname, packages, commands; installs `qemu-guest-agent` unless `agent=false`. A NoCloud seed (ISO 9660, label `cidata`) on a read-only virtio disk; a changed configuration applies again at the next boot. |

In the web UI: the *Network* page, a VM's *Network* tab (forwarded ports),
its *Firewall* and *Cloud-Init* tabs, and *Storage → Images → Import from
URL*.

### Users, roles and API tokens (optional)

Off by default: anyone who reaches qfa (with `QFA_TOKEN`, when it is set)
may do everything. With `QFA_AUTH=users` in `deploy/.env`, qfa has users:

- The first start creates the user `admin`. Its password is
  `QFA_ADMIN_PASSWORD`, or a random one written to
  `$QFA_ROOT/auth/initial-admin-password`. Change it, then delete the file.
- Each user has a role:
  - `admin`: everything, users included;
  - `operator`: every tool but `user_manage`;
  - `viewer`: the read-only tools. A viewer also cannot do VM actions, use
    the console, upload or clean up from the UI.
- The web UI asks for a user name and password. The session cookie is
  HttpOnly and SameSite=Strict. Sessions end after 12 hours idle or 7 days
  at most; they survive a restart of qfa-server (kept by hash in
  `$QFA_ROOT/auth/sessions.json`).
- After 5 failed sign-ins, the user name and the address are locked out for
  a while, longer after each further failure.
- MCP clients send an API token as `Authorization: Bearer <token>`; qfa's
  CLI reads it from `QFA_TOKEN`. A token acts as its user, with at most the
  user's role, and may expire. `QFA_TOKEN` itself stays an admin token.
- Disabling a user, changing their password or deleting them signs them
  out at once. A role change also applies at once.
- **Per VM**, as Proxmox's VM permissions: a VM belongs to the user who
  made it (also through a restore, a clone, a fork or an ISO deploy).
  Operators and viewers see and use only their VMs and the VMs shared with
  them; a share is `operator` or `viewer` and gives at most the user's own
  role. Admins, and users set to work on every VM (`all_vms`), see all.
  Other users' VMs are missing from every list (VMs, network, storage,
  backups, tasks), and calls naming them are refused. The VM's
  *Permissions* tab in the web UI shares it.
- The activity feed shows each user their own calls and the calls on the
  VMs they own; admins and `all_vms` users see everything.
- Images and ISOs belong to who made them (a copy, an import, a VM saved
  as an image, an ISO deploy; an upload or download). Everyone sees and
  uses them; only the owner or an admin renames, changes or deletes one,
  and only admins those made before owners. Cleanups (`gc` other than a
  dry run, removing leftovers) are for admins.
- VMs made before VMs had owners show *no owner* to admins, and only
  admins and `all_vms` users see them until an admin gives them to a user
  (`vm_access owner=`, or the VM's *Permissions* tab).

| Tool | What it does |
|---|---|
| `user_manage` | Admins: list, add, update (role, password, disabled, `all_vms`), delete users; create and revoke their tokens. The last admin cannot be removed or demoted. |
| `vm_access` | A VM's owner and shares: shows them; the owner or an admin shares (`shares {user: operator\|viewer\|""}`); admins give the VM to another user (`owner`). |
| `account` | Your own account: who you are, your password, your API tokens. |

Users live in `$QFA_ROOT/auth/users.json`, with passwords as PBKDF2-SHA256
(600 000 rounds) and tokens as SHA-256. A new token's secret is shown only
once. The audit log (`audit.jsonl`) records who called each tool. Passwords
and token secrets never appear in the audit log or the activity feed; a
cloud-init password is kept as a SHA-512 crypt hash.

In the web UI, the *Users* page (named *Account* for operators and viewers)
manages users and tokens, and the top bar shows who is signed in, with
*Sign out*.

### Backups, tasks and usage graphs

| Tool | What it does |
|---|---|
| `backup_create` | Backs a VM up into `QFA_ROOT/backups/<vm>/<time>/`: its disks flattened (independent of the base image) and compressed, its firmware variables and settings. A running VM keeps running by default (`mode=live`): QEMU copies its disks as they were when the backup started (`blockdev-backup`, all disks at one point in time) while the guest keeps writing. With a guest agent, the guest's file systems are frozen (`guest-fsfreeze`; VSS on Windows) for that instant only, under a second, so the copy is consistent (`fs_frozen` in `backup_list`). Alternatives: paused while its disk files are copied (`mode=suspend`, crash-consistent, like a power cut), or shut down and started again (`mode=stop`). The compression runs afterwards. |
| `backup_restore` | Makes a new VM from a backup (the backed-up VM, if it still exists, is left alone), with a new identity, or the old one (`same_identity`) once that VM is gone. Works when the base image is gone. |
| `backup_list`, `backup_delete` | The backups, also of destroyed VMs. |
| `backup_schedule` | Backs a VM up every `every` (e.g. `24h`), keeping its `keep` newest scheduled backups. |
| `task_list`, `task_info`, `task_cancel` | Long operations (backups, restores, image copies and imports, clones, ISO installs) as tasks: state, progress, log; `task_info wait=N` waits for one. `vm_clone` and `image_manage action=copy` wait for the copy unless `background=true`, which returns the task. Cancelling an ISO install's task destroys the install VM. One backup or restore runs at a time, the others queue. Kept in `QFA_ROOT/tasks.jsonl`. |
| `vm_metrics` | Usage history of a VM or the host: CPU, memory, network and disk throughput (host: CPU, memory, load), over the last hour (10 s points), day (5 min) or week (30 min). Kept in `QFA_ROOT/metrics.json`. |

In the web UI: a VM's *Graphs* and *Backup* tabs, *Storage → Backups*, and
the *Tasks* page (the task log, each task's log, and the host's graphs).

### Installing from an ISO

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

### Parallel forks

`vm_fork` clones a VM's current state into 1–8 new VMs that continue from the
same instant (same RAM, devices, CPU state and disk contents), so an agent can
try hypotheses or parameters side by side instead of restoring one VM in
series:

```sh
bin/qfa call snapshot_restore '{"vm_id":"<id>","name":"pre-load"}'   # optional: fork from a snapshot
bin/qfa call vm_fork '{"vm_id":"<id>","count":3}'                    # -> clones: [...]
bin/qfa call guest_exec '{"vm_id":"<clone1>","shell":"insmod /root/mydrv.ko mode=1"}'
bin/qfa call guest_exec '{"vm_id":"<clone2>","shell":"insmod /root/mydrv.ko mode=2"}'
```

The source is paused while its state is captured, then continues: its top
disk layer (what the VM wrote over its base image) is frozen into a read-only
file with `blockdev-backup sync=top`, and its RAM and device state is saved
once by a migration to a file (`mapped-ram`, so zero pages are skipped). Each
clone gets a copy-on-write overlay on that layer (shared through hard links,
freed with the last clone) and loads the state with `-incoming`, which takes
seconds. Clones keep the source's NIC MACs (QEMU refuses device state whose
PCI config differs), start without snapshots, and are ordinary VMs
(`fork_of` in `vm_status`); forks of forks work. The pause is dominated by
writing the state, about the guest's RAM in use: seconds on an NVMe disk,
minutes on a slow one (measured: 4 GB Windows guest, 345 s on a SATA SSD
writing 17 MB/s). VMs with `hv_syndbg` (not migratable) or with kd attached
cannot be forked.

### Crash triage: crash_report and repro_run

`crash_report` turns a crash event into what is needed to act on it:

- a **title** and a stable **signature** (no addresses, task ids or
  timestamps), so equal signatures mean the same bug, across runs and VMs;
  `seen` counts the reports with that signature since the server started;
- the **culprit** frame, the first one that is not part of the reporting or
  trap machinery (`dump_stack`, `kasan_report`, `asm_exc_page_fault`...), with
  a few **source lines** around it;
- the **stack** resolved to `file:line`, with inlined callers (Linux:
  `addr2line` on the kernel build's `vmlinux` and the module builds' `.ko`;
  module sources map from the build container's `/work` back to the
  workspace), plus KASAN's allocation and free stacks;
- on Windows, the bugcheck code, name and parameters, and, when a kd session
  is open (e.g. after `kd_dump`), `!analyze -v`'s failure bucket and stack,
  plus the stop code's own documentation from the debugger (`!analyze -show
  CODE P1..P4`): a description and the meaning of every parameter, with the
  matching entry decoded when a parameter is one of a list of values. For
  `0x109` (PatchGuard), `args[3].decoded` reads e.g. `0x1: Modification of a
  function or .pdata`, and `0x1c` is a hooked `DRIVER_OBJECT`.

An oops followed by the panic it caused is one crash, reported where it
started. The report is read once the kernel has finished printing it (its end
marker, or the console going quiet).

`repro_run` runs a reproducer many times from one VM state and reports the
crash rate and the distinct signatures, for races and other intermittent bugs:

```sh
bin/qfa call repro_run '{"vm_id":"<id>","shell":"/root/stress.sh","runs":32,"parallel":4,"keep_crashed":true}'
# -> runs 32, crashes 7, crash_rate 0.22, signatures: [{signature, count, runs, example}], kept_clone
```

The VM is forked into `parallel` clones; each saves a snapshot and restores
it before each of its runs, so every run starts at the same instant. Outcomes
are `crash`, `ok`, `failed` (non-zero exit), `timeout` (a hang) or `error`.
The source VM is not touched; the clones are destroyed, except the first one
that crashed with `keep_crashed`, left paused at its crash for inspection.
Note that runs restored from one snapshot share the kernel's random state:
use the clock, not `/dev/urandom`, to vary them.

### Kernel bisection

`kernel_bisect` finds the commit that introduced a bug, like
`git bisect run`, with qfa's builds and VMs:

```sh
bin/qfa call kernel_bisect '{"src":"/ws/linux","good":["v6.11"],"bad":"v6.12",
  "test":"insmod /root/mydrv.ko && /root/test.sh","module_src":"/ws/mydrv","preset":"kasan"}'
bin/qfa call bisect_status '{"bisect_id":"<id>","wait_s":1800}'
```

Each step checks out the middle commit, builds it (incrementally: commits
are put into qfa's own work tree, `$QFA_ROOT/bisect/<id>/src`, through a
separate git index, rewriting only the files that changed, so the user's
repository is only read), rebuilds `module_src` against it if given (its
`.ko` files are copied to `/root`), boots it in a disposable VM and runs the
test. As with `git bisect run`, exit 0 is good, 125 skips the commit and any
other exit is bad; a crash is bad, and so is a test still running at
`test_timeout_s` (unless `hang_is_good`). Commits that do not build or boot
are skipped; `runs` repeats the test for intermittent bugs. The result is the
first bad commit, or, when only skipped commits remain, the candidates.

### qfa's QEMU and build_qemu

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

### Driver packages (INF + catalog)

Every Windows driver build also produces a driver package: `<name>.inf` (the
source directory's own `.inf` if it has one, else a generated INF for a
root-enumerated device `Root\<name>`, with the WDF sections for KMDF builds)
and `<name>.cat`, a catalog generated in Go (`internal/wincat`, the version 2
layout `inf2cat` writes: SHA-256 and SHA-1 members, Authenticode hashes for PE
files, sorted by hash as Windows' lookup expects) and signed with the test
certificate by osslsigncode. `win_driver_load` with `inf: true` installs it the
way a vendor package installs: the certificate is added to the guest's Root and
TrustedPublisher stores, the device is created and `UpdateDriverForPlugAndPlayDevices`
stages the package into the driver store (catalog verified) and runs the INF
(service, registry, WDF co-installer). The service then runs from
`DriverStore\FileRepository`. With `no_start` the package is only staged
(`pnputil /add-driver`). Failures are detailed in the guest's
`C:\Windows\INF\setupapi.dev.log`.

## Kernel and driver development

Set `QFA_WORKSPACES` (colon-separated host directories) in `deploy/.env`.
Build containers mount source trees from there read-only; outputs go to
`$QFA_ROOT/artifacts`, incremental object dirs to `$QFA_ROOT/build` (one
per source tree and configuration, so a `fuzz` build does not invalidate
modules built against a `kasan` one; a few GB each).

```sh
bin/qfa call build_linux_kernel '{"src":"/srv/src/linux","preset":"kasan","wait_s":900}'
bin/qfa call vm_create '{"image":"debian12-dbg","kernel":"<build_id>","wait_for_serial":":~# $"}'
bin/qfa call build_linux_module '{"src":"/srv/src/mydrv","kernel_build":"<build_id>"}'
bin/qfa call guest_file_push '{"vm_id":"<id>","build_id":"<module_build>","file":"mydrv.ko","dest":"/root/mydrv.ko"}'
bin/qfa call guest_exec '{"vm_id":"<id>","shell":"insmod /root/mydrv.ko"}'
```

Kernel builds start from `defconfig + kvm_guest.config` plus a debug
baseline (DWARF5 debug info, gdb scripts, `nokaslr`-friendly, pvpanic,
virtio/ext4 built in). Presets: `default`, `kasan`, `lockdep`, `full`;
extra lines via `config: ["CONFIG_X=y"]`.

### Windows kernel debugging (kd over kdcom)

Build the `windows-11-dbg` image once (unattended install, ~20 min, ~14 GB):

```sh
images/windows-11-dbg/build.sh "$QFA_ROOT"
```

**Evaluation license.** The image is Windows 11 Enterprise *Evaluation*. The
install activates it online (`slmgr /ato`, while setup still has network), which
starts a 90-day period; VMs created later run fine without network. An image
built without activation stays in *Notification* mode (`LicenseStatus 5`, no
grace period), and once an evaluation expires the WLMS service shuts Windows
down every hour. To check and extend it:

```sh
# days left (GracePeriodRemaining is in minutes) and rearms left
bin/qfa call guest_exec '{"vm_id":"<id>","path":"C:\\Windows\\System32\\cscript.exe","args":["//nologo","C:\\Windows\\System32\\slmgr.vbs","/dlv"]}'
# activate (VM created with "network":"nat") or, near expiry, rearm: another
# 90 days, a few times (see "Remaining Windows rearm count"); reboot after /rearm
...slmgr.vbs","/ato"]   ...slmgr.vbs","/rearm"]
```

Do it in a VM made from the image and save it back with
`image_create_from_vm`: snapshots and VMs inherit the license state of the
image they were created from. When the rearms run out, rebuild the image.

Then debug a target VM from a second VM of the same image (kd.exe runs there;
qfa bridges the serial debug link, so the VMs share nothing):

```sh
bin/qfa call vm_create '{"image":"windows-11-dbg","name":"target","ram":"6G","cpus":4}'
bin/qfa call vm_create '{"image":"windows-11-dbg","name":"dbg","ram":"4G"}'   # no network needed
bin/qfa call kd_attach '{"vm_id":"<target>","debugger_vm_id":"<dbg>"}'
bin/qfa call kd_break  '{"vm_id":"<target>"}'
bin/qfa call kd_command '{"vm_id":"<target>","command":"bp nt!NtCreateUserProcess"}'
bin/qfa call kd_command '{"vm_id":"<target>","command":"g"}'
bin/qfa call kd_command '{"vm_id":"<target>","command":"","wait_s":60}'   # wait for the hit
bin/qfa call events_wait '{"vm_id":"<target>","types":["crash"],"timeout_s":600}'  # bugchecks
bin/qfa call kd_command '{"vm_id":"<target>","command":"!analyze -v","wait_s":1800}'
```

kdcom runs at 115200 baud (~10 KB/s): breakpoints, stacks and `lm` are
instant, but `!analyze -v` reads ~9 MB of target memory and takes ~15 min.
For memory-heavy work use **KDNET** (`!analyze -v` in ~66 s):

```sh
bin/qfa call vm_create '{"image":"windows-11-dbg","name":"target","ram":"6G","no_hyperv":true}'
bin/qfa call kd_configure '{"vm_id":"<target>","transport":"net"}'   # bcdedit + reboot
bin/qfa call kd_attach '{"vm_id":"<target>","debugger_vm_id":"<dbg>","transport":"net"}'
```

Every Windows VM has an e1000e on a unix-socket netdev; qfa bridges the two
VMs' NICs into a private link (169.254.10.1 on the debugger, no DHCP).
`no_hyperv` is required: with Hyper-V enlightenments Windows routes KDNET to
the hypervisor's synthetic debugger (`kdnet.exe` lists `busparams=VM`), which
QEMU does not provide, and the e1000e is never claimed.

Alternatively keep the enlightenments with QEMU's Hyper-V synthetic debugger
(`vm_create hv_syndbg:true`, then `kd_configure`/`kd_attach` with
`transport:"syndbg"`): same speed (`!analyze -v` ~60 s), but QEMU cannot
snapshot such a VM. qfa runs a small relay sidecar in the VM container's
network namespace for it.

| transport | target needs | `!analyze -v` | snapshots |
|-----------|--------------|---------------|-----------|
| `com` (default) | nothing | ~15 min | yes |
| `net` (KDNET, e1000e) | `no_hyperv` | ~66 s | yes |
| `syndbg` (KDNET, hv-syndbg) | `hv_syndbg` | ~60 s | **no** |

### Crash dumps (fastest post-mortem)

`kd_dump` has QEMU write a Windows crash dump of the target from outside the
guest (`dump-guest-memory -w`, ~1 s), wraps it in a one-file exFAT disk image
that qfa writes itself (metadata plus one in-kernel copy), hot-plugs that into
the debugger VM as a read-only SCSI disk and opens it with `kd -z`; kd reads
only the pages it needs. No debug link, any transport,
Hyper-V enlightenments kept; the target is not modified (it may stay on its
blue screen, keep running, or be restored from a snapshot meanwhile):

```sh
bin/qfa call events_wait '{"vm_id":"<target>","types":["crash"],"timeout_s":600}'  # guest_panicked
bin/qfa call kd_dump '{"vm_id":"<target>","debugger_vm_id":"<dbg>","command":"!analyze -v"}'
bin/qfa call kd_command '{"vm_id":"<target>","command":"!process 0 0"}'
bin/qfa call kd_detach '{"vm_id":"<target>"}'
```

Measured on a 4 GB target (NotMyFault, bugcheck 0xD1): dump written in 1.1 s,
disk image built in 2–6 s, mounted in ~2.5 s, kd at its prompt in 10–15 s in
all; `!analyze -v` in 7–17 s with a warm symbol cache (32 s cold). If the
hot-plug fails, the dump is copied over the file port instead (~70 s per
4 GB). It needs VMs created by this qfa version (vmcoreinfo device, file
port, `qfascsi` controller) and the guest's fwcfg driver, which the virtio-win
guest tools install. The image (`run/dump.img` of the debugger VM, as large as
the target's RAM) is removed on `kd_detach`.

kd opens a QEMU dump on processor 0, which on a multiprocessor guest is
usually just frozen in the bugcheck NMI. `kd_dump` finds the processor whose
thread called `KeBugCheckEx` (`!running -t`), switches kd to it, and returns
that thread's stack with source lines as `bugcheck_stack`. For bugchecks that
carry an exception context (0x7E, 0x3B, 0x50, 0xD1...) `!analyze -v` gets the
culprit right by itself; for those without one, notably Driver Verifier's
(0xC1, 0xC4, 0xD6), it analyzes the dump's event thread on processor 0 and
blames the wrong code (e.g. `nt!KiCheckStall`): read the frame below
`KeBugCheckEx` in `bugcheck_stack` instead.

### Symbols

kd's default symbol path is `srv*C:\qfa\sym*@SYMSRV@`: `@SYMSRV@` is an HTTP
symbol server that qfa-winhelper runs on 127.0.0.1 in the debugger VM,
forwarding over the file port to qfa-server, which keeps everything in
`$QFA_ROOT/symcache` and fetches misses from `QFA_SYM_UPSTREAM` (Microsoft's
server by default; `off` for offline use). Symbols therefore survive debugger
VMs, and those VMs need no network. `kd_symbols` shows the cache.

### Windows Secure Kernel (VBS, VTL1)

`vm_create vbs=true` exposes VT-x to a Windows guest (qemux hides it from
Windows by default), so Windows can launch its hypervisor; `win_vbs
action=enable` turns Virtualization-Based Security on (registry +
`hypervisorlaunchtype auto`, one reboot) and reports Device Guard's state.
qfa's Windows VMs (stealth ones aside) boot without Secure Boot, so `win_vbs` leaves out
`RequirePlatformSecurityFeatures` (with it set to 1, VBS stays "configured,
not running").

NT's debugger cannot see VTL1, but QEMU's gdbstub sees every VTL.
`win_securekernel` (kd attached) turns boot debugging on and reboots once:
winload prints `SecureKernel virtual image base = 0x...` to the boot
debugger, qfa records it (event `securekernel`), reads `securekernel.exe`'s
PE timestamp from the guest, loads the PDB in kd with
`.reload /f securekernel.exe=base,size,timestamp` and resolves names:

```sh
qfa call vm_create '{"profile":"securekernel","name":"ium"}'   # all of the below, ~6 min
qfa call win_securekernel '{"vm_id":"<id>","symbols":["IumInvokeSecureService"]}'
# -> base 0xfffff8062e429000, symbols {IumInvokeSecureService: 0xfffff8062e43c7f0}
qfa call dbg_attach '{"vm_id":"<id>"}'
qfa call dbg_break '{"vm_id":"<id>","location":"*0xfffff8062e43c7f0","hardware":true}'
qfa call dbg_continue '{"vm_id":"<id>","wait_s":180}'   # -> breakpoint-hit in VTL1
```

Limits: hardware breakpoints only (4; software breakpoints do not work in
VTL1), single-stepping in VTL1 is unreliable (set another breakpoint and
continue), and the base changes at every boot (KASLR) but not across
`snapshot_restore`. Snapshots of a VBS VM work (6 GiB: ~60 s to save, ~40 s
to restore). The host needs nested virtualization (`kvm_intel nested=1`).
Approach from J. Jagt, *Analysis of Windows Secure Kernel security bugs*
(Radboud, 2025), and ntoseye's VBS notes.

**Secure calls.** `win_sk_trace` counts the calls NT makes into VTL1 for a
time window or while a guest command runs: a gdb hardware breakpoint on
`nt!VslpEnterIumSecureMode` that never stops the guest reads the secure
service call number (SSCN, in `rdx`) and the caller, and kd names the
callers. SSCNs change between builds; this maps them on the guest's own:

```sh
qfa call win_sk_trace '{"vm_id":"<id>","seconds":30}'
# -> 508 calls: sscn 241 from nt!VslFastFlushSecureRangeList+0xd8, ...
qfa call win_sk_trace '{"vm_id":"<id>","shell":"sc stop beep & sc start beep"}'
```

**VTL1 memory after the fact.** At a VTL1 breakpoint, `dbg_registers`
gives VTL1's CR3; `mem_translate` and `mem_read` with `cr3` walk those page
tables later, from VTL0 (`mem_translate` shows each level's entry).

**Replaying a secure call.** `snapshot_create` while gdb holds the guest at
a breakpoint (e.g. `IumInvokeSecureService`) keeps the debugger attached
and saves that exact stop; `snapshot_restore` brings it back paused there
(the result says so): `dbg_attach`, change the input, `dbg_continue`, and
restore again. That is the loop behind snapshot-based fuzzing of the secure
call interface (Jagt §7.1; Amar & King, Black Hat 2020).

### Debugging the Windows hypervisor (hvix64)

`kd_configure hypervisor=on` sets `bcdedit /hypervisorsettings serial
debugport:3` and `hypervisordebug on` on a VBS VM and reboots. Then
`kd_attach target=hypervisor` with a second debugger VM (~2.5 min): a
running hvix64 often ignores a new debugger, so qfa reboots the target and
breaks in while the hypervisor starts (`hv+0x3a69e0`, one processor up, no
public symbols); `g` lets Windows boot. A hypervisor already stopped (an
earlier session) is taken as is, without a reboot. After that, `kd_break`,
`kd_command` (`r`, `db`, `ba`, ...) and `g` work while Windows runs (break
in 0.4 s, `db` of 4 KB in 0.3 s); `vm_status.hypervisor_kd` shows the link.

hvix64 polls its UART and gives up on a kd packet that does not arrive
within ~70 ms. QEMU's 16550 hands received bytes over a few at a time, one
main-loop round trip each, so kd's larger packets (`SetContext`, 1.3 KB,
sent on every `g` after a break-in) never made it and the VM hung in the
hypervisor. qfa's QEMU therefore carries `patches/0002-serial-rx-fifo-size.patch`:
`isa-serial,rx-fifo-size=N` buffers up to N received bytes whether or not
the guest enabled the FIFO, and VBS VMs get `rx-fifo-size=4096` on COM3
(VMs created before need recreating). The link also forwards whole kdcom
packets, stops break-ins at the hypervisor's first exception state change
(a break-in byte between packets makes kdcom ask for a resend), and resumes
again when a `g` stops on a break-in byte left in the UART's buffer.

**Over the network.** On a VM created with `vbs=true no_hyperv=true`,
`kd_configure hypervisor=on transport=net` puts hvix64's debugger on the
VM's e1000e (KDNET, `hypervisorbusparams` pinned, `hypervisordhcp no`) and
`kd_attach target=hypervisor transport=net` reaches it through the same
bridge as the kernel's KDNET; the kernel's kd then uses com. With QEMU's
Hyper-V enlightenments hvix64 never sends on the e1000e (the boot just
stalls ~4 min). Measured on the same build:

| | serial (patched QEMU) | KDNET |
|---|---|---|
| `kd_attach` (reboot + break-in) | ~140 s | ~36 s |
| break-in while Windows runs | 0.4 s | 0.1 s |
| `db` 4 KB | 0.3 s | < 0.1 s |

Serial works on any VBS VM (the `securekernel` profile keeps the
enlightenments); KDNET is faster but needs `no_hyperv`.

### Building and loading Windows drivers

`build_windows_driver` cross-compiles the `.c` files at the top of a source
directory into a test-signed x64 `.sys` with a PDB (clang/lld from llvm-mingw,
mingw-w64 DDK headers; `make build-images` builds `qfa/build-windows:dev`):

```sh
bin/qfa call build_windows_driver '{"src":"/path/to/ws/mydrv"}'
bin/qfa call win_driver_load '{"vm_id":"<target>","build_id":"<id>","params":{"Boom":1}}'
bin/qfa call kd_attach '{"vm_id":"<target>","debugger_vm_id":"<dbg>"}'
bin/qfa call kd_command '{"vm_id":"<target>","command":"bu mydrv!DriverEntry"}'
```

Every successful build is published to the symbol cache (`<name>.pdb/<GUID><age>/`
from the image's CodeView record, plus the `.sys` itself), so kd resolves
`mydrv!...` and source lines with the default symbol path; `driver_builds` is
no longer needed.

**KMDF:** pass `"kmdf":"1.15"` (Windows 10 1507+) up to `"1.33"` (Windows 11).
The build image carries Microsoft's public KMDF headers (MIT,
[Windows-Driver-Frameworks](https://github.com/microsoft/Windows-Driver-Frameworks),
patched for clang and a case-sensitive filesystem) and qfa's own loader stub
in place of the WDK's `WdfDriverEntry.lib`: its `FxDriverEntry` binds to the
in-box framework through `wdfldr.sys` (`WdfVersionBind`, bind info v2 for
1.25+), calls your `DriverEntry` and unbinds on unload. For KMDF builds
`win_driver_load` writes `params` to the `Parameters` subkey, where
`WdfDriverOpenParametersRegistryKey` looks. See `examples/windows/qfa_kmdf`
(non-PnP driver; `!wdfkd.wdfldr` lists it as a 1.33 client).

**Driver Verifier** (`win_driver_load` with `"verifier":"standard"`, hex
flags such as `"0x209bb"`, or `"off"`): bugs that pass silently otherwise
(pool overruns, leaks at unload, IRQL violations, DDI misuse) bugcheck at
the faulty call. Driver Verifier's settings take effect at boot, so qfa
reboots the VM when they change (~1–3 min) and waits for the guest agent;
later loads of that driver stay verified, and snapshots taken afterwards keep
it, so snapshot once after the first verified load. `win_verifier` manages
Verifier on its own: `set` for several drivers with named flags
(`standard`, `low_resources` to fail pool allocations at random,
`io`, `deadlock`, `dma`...) or hex, `query` for the counters (global and
per driver: failed allocations, pool use, loads), `off`. (`verifier /dif ... /now`
avoids the reboot, but only for drivers already loaded, and it is dropped
when they unload.) `examples/windows/qfa_hello_win` has Verifier-only bugs:
`Boom` 2 overruns a 13-byte pool block, which Verifier reports at the free as
0xC1/0x24 with `qfa_hello_win!DriverEntry` under
`nt!DifExFreePoolWithTagWrapper` (kd shows the line of the return address,
just after the call); `Boom` 3 leaks pool, reported at unload (0xC4/0x62,
`nt!VfPoolCheckForLeaks`; the driver is gone from the stack by then, and
`!analyze -v` names it in the arguments).

**PnP drivers** (`win_driver_load` with `"pnp":true`): qfa creates a
root-enumerated test device (hardware id `Root\<name>`) whose `Service` is
your driver, so PnP loads it as the function driver and runs `AddDevice` /
`EvtDriverDeviceAdd` and the PnP/power callbacks, without an INF or a signed
catalog. Reloading removes the device first, which unloads the driver. See
`examples/windows/qfa_kmdf_pnp` (`Boom` 1 crashes in `EvtDriverDeviceAdd`,
2 in `EvtDeviceD0Entry`).

Not supported: KMDF class extensions (SpbCx, UcmCx, ...: their headers ship
only with the WDK) and UMDF (the client-side loader stub is not public, and
UMDF drivers install only through an INF).

`params` become REG_DWORD values in the service key (the `RegistryPath`
DriverEntry receives). See `examples/windows/qfa_hello_win`. The mingw-w64
headers lack a few newer WDK definitions; define them in your source.

Large uploads: `qfa call guest_file_write - < args.json`.

### Debugging with gdb

`dbg_attach` runs gdb inside qfa-server against the VM's gdbstub, with the
kernel build's `vmlinux` and the Linux gdb scripts (`lx-dmesg`, `lx-ps`,
`lx-lsmod`, `$lx_current()`...). With `module_builds`, module symbols are
loaded when a module loads, so breakpoints in `module_init` functions work:

```sh
bin/qfa call dbg_attach '{"vm_id":"<id>","module_builds":["<module_build>"]}'
bin/qfa call dbg_break '{"vm_id":"<id>","location":"mydrv_init"}'      # pending until load
bin/qfa call dbg_continue '{"vm_id":"<id>","wait_s":1}'
bin/qfa call guest_exec '{"vm_id":"<id>","shell":"insmod /root/mydrv.ko"}'  # from another shell
bin/qfa call dbg_continue '{"vm_id":"<id>","wait_s":30}'               # -> breakpoint-hit
bin/qfa call dbg_backtrace '{"vm_id":"<id>"}'
bin/qfa call dbg_command '{"vm_id":"<id>","command":"next"}'
```

### Linux crash dumps

`linux_dump` has QEMU write the VM's memory as an ELF dump (a few seconds for
4 GB, from outside the guest: no kdump, works on a panicked or wedged VM) and
analyzes it inside qfa-server with [crash](https://github.com/crash-utility/crash)
9 and [drgn](https://github.com/osandov/drgn), against the kernel build's
`vmlinux` and the `.ko` files of `module_builds`. The dump is kept in the VM's
run dir, so follow-up calls take ~6 s and the VM may be restored meanwhile
(`new: true` takes another).

```sh
# in the guest first, so the faulting task stays frozen in the dump:
#   echo 1 > /proc/sys/kernel/panic_on_oops
bin/qfa call linux_dump '{"vm_id":"<id>","module_builds":["<module_build>"]}'
#  -> fault: {rip: "qfa_hello_init+0x76/0xff0 [qfa_hello]", line: "Line 15 of qfa_hello.c", source: ...}
#     outputs: sys, bt (insmod -> load_module -> do_one_initcall -> exception RIP), log | tail
bin/qfa call linux_dump '{"vm_id":"<id>","commands":["bt -a","kmem -i","ps -m"]}'
bin/qfa call linux_dump '{"vm_id":"<id>","drgn":"for t in for_each_task(prog): print(t.pid.value_(), t.comm.string_())"}'
```

Kernel builds from this qfa version set `CONFIG_FW_CFG_SYSFS`, and Linux VMs get
a `vmcoreinfo` device, so the dump carries VMCOREINFO. Without
`panic_on_oops` an oops kills only the task, which is gone from the dump; the
log (and `fault`) still has the trace. Dumps are as large as the VM's RAM:
on a slow disk, a snapshot restore right after one competes with it for I/O.

Tip: `dbg_break oops_begin` stops the guest at any oops; `dbg_backtrace`
continues past the exception entry using the saved `pt_regs` and reports the
faulting line. `mem_read` reads virtual/physical memory without gdb.

The `debian12-dbg` image is produced by qfa itself from `debian12` with
[images/linux-debian-dbg/prepare.sh](images/linux-debian-dbg/prepare.sh)
and `image_create_from_vm`.

### Memory forensics (Volatility 3)

`mem_analyze` runs Volatility 3 plugins over a dump of a VM's memory: the
last one `kd_dump` or `linux_dump` wrote, or a new one taken from outside the
guest. It sees what the OS itself may hide or no longer report: processes and
drivers found by scanning memory (`windows.psscan`, `windows.driverscan`),
IRP/SSDT/callback hooks (`windows.driverirp`, `windows.ssdt`,
`windows.callbacks`), injected code (`windows.malfind`), handles, sockets,
registry keys; `linux.pslist`, `linux.lsmod`, `linux.check_syscall`,
`linux.check_modules`, `linux.malfind` on Linux.

```sh
bin/qfa call mem_analyze '{"vm_id":"<id>","plugins":["windows.pslist","windows.driverscan"]}'
bin/qfa call mem_analyze '{"vm_id":"<id>","plugins":["linux.lsmod","linux.check_syscall"]}'
```

Windows symbols are fetched by Volatility from Microsoft's symbol server once
per kernel and cached in `data/volatility/cache` (the server needs internet
access the first time). Linux symbols are generated from the kernel build's
vmlinux with dwarf2json (about 30 s the first time, then cached with the
build); module symbols are not included.

### Deterministic record/replay

A VM created with `record: true` runs under TCG with an instruction counter
and QEMU logs every non-deterministic input (interrupt timing, disk
completions, serial and guest-agent bytes, clock reads). `vm_replay` ends the
recording and creates a VM that re-executes it instruction for instruction
from where recording started, paused at the first instruction. gdb attached
to it can run backwards: `reverse-stepi`, `reverse-continue` (to an earlier
breakpoint or watchpoint), so a heisenbug caught once can be examined as
often as needed, and a watchpoint plus `reverse-continue` finds who wrote a
corrupted value.

```sh
bin/qfa call vm_create '{"image":"debian12-dbg","kernel":"<build>","record":true,"wait_for_serial":":~# $","wait_timeout_s":1200}'
# reproduce the bug (guest_file_push, guest_exec, serial_send...), then:
bin/qfa call vm_replay '{"vm_id":"<recording>"}'          # -> replay_vm, paused
bin/qfa call dbg_attach '{"vm_id":"<replay>","module_builds":["<mod>"]}'
bin/qfa call dbg_break '{"vm_id":"<replay>","location":"exc_general_protection"}'
bin/qfa call dbg_continue '{"vm_id":"<replay>","wait_s":3600}'
bin/qfa call dbg_command '{"vm_id":"<replay>","command":"reverse-stepi","wait_s":3600}'
bin/qfa call dbg_break '{"vm_id":"<replay>","location":"qfa_hello_init"}'
bin/qfa call dbg_command '{"vm_id":"<replay>","command":"reverse-continue","wait_s":3600}'
```

Measured with the `qfa_hello boom=1` crash (KASAN kernel, about 26.3 billion
instructions from boot to the fault, a 14 MB log): the replay reaches the
fault in about 4 minutes; `reverse-stepi` takes as long and
`reverse-continue` twice as long, because QEMU runs backwards by replaying
forward again from the start.

Limits, all from QEMU: Linux guests booting a qfa kernel build only, one vCPU
(QEMU refuses record/replay with more), no network, no snapshots or forks,
and TCG is slow (a KASAN kernel takes about 6 minutes to boot).

qfa writes these VMs' QEMU command line itself, around what QEMU can record:

- Only character devices declared with `-serial` are recorded. The guest
  agent's channel is the fifth one (`serial4`, which q35 does not attach to
  a UART), behind a virtio-serial port, so it is recorded and has flow
  control. A UART fed from the log overruns its FIFO at about 80 bytes/s,
  and the console is one, so qfa types into it a few bytes at a time.
- The agent's backend is a pair of FIFOs (`pipe:`), not a socket. A
  socket's connections open and close the port for the guest, and QEMU does
  not log them.
- A virtio-serial port arms a timer when its state is loaded. A recording
  that saved the initial snapshot would therefore diverge from a replay that
  loads it. qfa saves snapshot `init` from a paused QEMU first, and both runs
  start from it.
- The replay VM saves snapshot `rrstart` at its instruction 0, because
  reverse execution only seeks from snapshots stamped with an instruction
  count.

### Fault injection: fault_inject

Error paths are where drivers hide their bugs, and they rarely run.
`fault_inject` drives them with the kernel's fault injection (kernels built
with preset `faults` or `fuzz`): `kind` `slab` (kmalloc and friends),
`page_alloc`, `usercopy` (copy_{from,to}_user) or `function` (any function
marked `ALLOW_ERROR_INJECTION`, returning `retval`). With `shell`, failures
are limited to that command (task filter): set `module` to fail only calls
made with that module's code on the stack, and `times`/`probability`/
`interval` as in the kernel's documentation. `sweep: N` reruns the command
failing exactly its 1st, 2nd, 3rd... call (`fail-nth`) until the kernel
reports a bug or no call is left, i.e. every error path once:

```sh
bin/qfa call fault_inject '{"vm_id":"<id>","kind":"slab","sweep":50,
  "shell":"echo 1 > /sys/module/qfa_hello/parameters/alloc_test"}'
# failing call 12 made the kernel report a bug -> crash_report:
# KASAN: double-free in qfa_alloc_test [qfa_hello], qfa_hello.c:55
```

The sweep counts the calls made by the command's shell, its builtins and
redirections (writing to sysfs, procfs or a device node: the usual way to
poke a driver); a program it starts does not inherit `fail-nth`, so a
program swept must write `/proc/thread-self/fail-nth` itself. Without
`shell`, injection is left on for the whole guest (`off: true` stops it).

### Tracing: trace_run

`trace_run` runs a command under ftrace, limited to its process (and its
children): `module` traces all functions of a loaded module as a call graph
with times (`function_graph`), `functions` takes filter patterns, `events`
tracepoints (`kmem:kmalloc`, `irq:*`) and `probes` kprobes in kprobe_events
syntax (`p:open do_sys_openat2 dfd=%di`). It returns per-function (or
per-event) counts and total time, and the raw trace. Kernels built by qfa
have the function tracers in the baseline.

### Hot-plug: device_add / device_del

Probe and remove paths without a reboot: `device_add` plugs any QEMU device
into a running VM (`edu` and `pci-testdev` test devices, `nvme`,
`virtio-blk-pci` or `usb-storage` disks with a fresh image of `disk_mib`,
`e1000e`...), on one of the spare PCIe root ports each VM gets (four;
`vm_create` `hotplug_ports` sets 1-8, or -1 for none);
`device_del` unplugs it and waits for the guest to let go (a timeout means
the driver's remove path is stuck, or the guest ignored the request);
`device_list` lists them. Linux guests need `CONFIG_HOTPLUG_PCI_ACPI`
(QEMU's q35 signals hot-plug through ACPI, not natively): distro kernels
have it, and so do qfa kernels built from now on.
Hot-added devices are VM state: unplug them before forking or restoring a
snapshot taken without them.

### Memory diffs and packet capture

`mem_diff` shows what changed in guest memory, before and after a command
(`shell`) or between snapshots (`from`, `to`; default now, and the VM
returns to its current state afterwards), for regions given as kernel
symbols (`jiffies`, `my_dev+0x40`), virtual or physical addresses: changed
byte runs and changed 64-bit values. "Which fields did this IOCTL touch?"

`net_capture` records a VM's traffic from QEMU (`filter-dump`, invisible to
the guest) into a pcap file and summarizes it: protocols, flows, and the
first packets one line each. With `shell` it captures around a command;
otherwise `action` `start` and `stop`. The pcap opens in Wireshark.

### Session timeline

`session_timeline` (and the **Timeline** button on a VM's page in the web
UI, `/ui/api/vms/<id>/timeline?format=html|md|json`) exports what happened
to a VM for a human: every agent tool call about it, from the audit log,
with arguments, duration and errors, and its events (crashes, reboots,
snapshots, devices) in time order. Both survive server restarts: each VM
keeps its last 1000 events in `vms/<id>/events.jsonl` (sequence numbers
continue, so `events_wait` cursors stay valid), and the audit log rotates
at 64 MiB (`audit.jsonl.1` to `.3`), which the timeline reads too.

### Code coverage and fuzzing support (KCOV)

Kernels built with preset `fuzz` have KASAN, KCOV (with comparison
operands, as coverage-guided fuzzers such as syzkaller use) and fault
injection; module builds against them are instrumented too. `cov_run` runs one
command in the guest with KCOV enabled for it and reports the kernel
functions it reached and the covered lines per source file, with an annotated
listing (`>` = covered) of module sources:

```sh
bin/qfa call cov_run '{"vm_id":"<id>","command":["/root/test-ioctl","/dev/mydrv"],"module_builds":["<mod>"]}'
```

KCOV is per task: the command's own kernel work is recorded (its syscalls,
faults; module init for `insmod`), not that of processes it forks, so run
the program that does the work directly rather than through a shell.
Coverage of module init code is resolved only while the module's init
sections exist (a module whose init fails or crashes); after a successful
load they are freed and those points count as `unresolved_points`.

## Base images

`$QFA_ROOT/images/<name>.qcow2`, plus optional `<name>.json`:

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

## Development

```sh
make test     # go test -race in golang:1.25
make vet
make check    # gofmt, vet and tests: what CI (.github/workflows/ci.yml) runs
make hooks    # pre-commit hook: gofmt and vet before each commit
make build    # bin/qfa-server, bin/qfa
```

`make e2e` runs end-to-end scenarios (`e2e/`) against the running stack,
with real VMs, taking tens of minutes. `RUN=` selects scenarios:

| Scenario | Needs | Covers |
|---|---|---|
| `TestLinux` | `QFA_E2E_KERNEL` (or `QFA_E2E_LINUX_SRC`, built with preset `kasan`) | fork, gdb, `linux_dump` + drgn, `mem_analyze` |
| `TestWindows` | the `windows-11-dbg` image | WDM crash + kd, `crash_report`, Driver Verifier and `win_verifier`, INF install, KMDF PnP, `mem_analyze` |
| `TestFaults` | `QFA_E2E_FAULTS_KERNEL` (a build with preset `faults`) | `trace_run` (graph, events, kprobe), `fault_inject` scoped and sweep finding a double free |
| `TestDebugTools` | `QFA_E2E_KERNEL` | `net_capture`, `mem_diff` (command, snapshot), `device_add`/`device_del`, `session_timeline` |
| `TestCoverage` | `QFA_E2E_FUZZ_KERNEL` (a build with preset `fuzz`) | `cov_run` on a module's init |
| `TestWebUI` | `QFA_E2E_KERNEL` | overview, display WebSocket, console stream, activity feed, stop and start, Host check |
| `TestLifecycle` | `QFA_E2E_KERNEL` | `vm_stop`/`vm_start`, `vm_reset`, `vm_reboot` |
| `TestBisect` | `QFA_E2E_BISECT_SRC` (a repository made by `scripts/make-bisect-repo.sh`) | `kernel_bisect` finding the commit that introduces a crash |
| `TestQemuBuild` | `QFA_E2E_KERNEL` | `build_qemu` with qfa's patches, a VM on the result |
| `TestOps` | the `debian12-dbg` image (about 6 minutes) | quota errors, `/healthz`, `gc` dry run, the `isolated` network (internet yes, host and LAN no), a VM expiring and `vm_ttl` |
| `TestProfiles` | `debian12-dbg` with a `kasan` kernel build, `windows-11-dbg` and nested KVM (about 15 minutes) | the `qfa://guide` resource and prompts, `vm_create profile=linux-module`, and `profile=securekernel` up to a gdb hardware breakpoint hit in VTL1 |
| `TestReplay` | `QFA_E2E_RR=1` and `QFA_E2E_KERNEL` (about 30 minutes) | record, replay to the fault, `reverse-stepi`, `reverse-continue` |

```sh
QFA_E2E_KERNEL=<build> make e2e RUN=TestLinux
```

## Credits

The web UI's icons (`internal/webui/static/icons`) come from the **Silk**
icons by Mark James ([FamFamFam](http://www.famfamfam.com/lab/icons/silk/)),
licensed under [Creative Commons Attribution 2.5](https://creativecommons.org/licenses/by/2.5/),
in the SVG versions DeepLook uses.

## License

qfa is licensed under the [Apache License 2.0](LICENSE), except:

- `patches/`: changes to QEMU, its guest agent (`patches/qga`) and edk2/OVMF
  (`patches/ovmf`). They are under the license of the upstream files they
  change: for QEMU mostly GPL-2.0-or-later, for edk2 BSD-2-Clause-Patent.
- Files that name another license in their header, such as
  `examples/linux/qfa_hello/qfa_hello.c` (GPL-2.0).
- The icons, see [Credits](#credits).

Windows, the distributions' images, QEMU, noVNC and the other software qfa
downloads or builds are not part of this repository and keep their own
licenses.
