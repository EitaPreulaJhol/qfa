[qfa](../README.md) › Windows kernel and driver development

# Windows kernel and driver development

Set `QFA_WORKSPACES` first, as for [Linux](linux.md#building-kernels-and-modules).

## Building and loading Windows drivers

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

### C++, and Microsoft's WDK

Sources in C++ (`.cpp`, `.cc`, `.cxx`) are built with Microsoft's own headers
and libraries instead (WDK, SDK, and Visual C++'s standard library headers;
clang and lld still do the work). `"toolchain":"wdk"` does the same for a
driver in C. The files come under Microsoft's licenses, so the image is not
part of `make build-images`: read the licenses named in
`images/build-windows-wdk/Dockerfile`, then make it once (1.7 GB):

```sh
make wdk-image ACCEPT_MICROSOFT_LICENSES=yes
bin/qfa call build_windows_driver '{"src":"/path/to/ws/qfa_cpp","kmdf":"1.31"}'
```

Do not push that image to a registry. `examples/windows/qfa_cpp` is a KMDF
driver with templates and RAII whose device answers `ioctl_send`. In the
kernel there is no C++ runtime: no exceptions or RTTI, constructors of global
objects do not run (the build warns), and `operator new` is yours to define.
Headers that need no runtime (`<type_traits>`, `<utility>`, `<new>`...) work.

- KMDF 1.35 is available too, and the class extensions: include
  `<spb/1.1/spbcx.h>` and pass `"libs":["spb/1.1/spbcxstubs"]`.
- The code targets Windows 10 1507 (`NTDDI_VERSION=0x0A000000`); for newer
  APIs pass another in `defines`.
- `QFA_WDK_BUILD_IMAGE` names another image.

Not supported: UMDF, and class extensions with the default toolchain.

`params` become REG_DWORD values in the service key (the `RegistryPath`
DriverEntry receives). See `examples/windows/qfa_hello_win`. The mingw-w64
headers lack a few newer WDK definitions; define them in your source or use
`"toolchain":"wdk"`.

Large uploads: `qfa call guest_file_write - < args.json`.

## Driver packages (INF + catalog)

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

## Windows kernel debugging (kd over kdcom)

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

## Talking to a driver: ioctl_send

`ioctl_send` calls DeviceIoControl, ReadFile and WriteFile on a device without a
test program ([all of it](linux.md#talking-to-a-driver-ioctl_send)):

```sh
bin/qfa call ioctl_send '{"vm_id":"<id>","device":"MyDrv","calls":[
  {"code":"0x222004","data":"05000000 07000000","out_len":8}]}'
```

- `device`: a name (`MyDrv`, `\\.\MyDrv`), a kernel path (`\Device\MyDrv`) or the
  `{GUID}` of a device interface, for PnP drivers.
- `data` is the input buffer; the output buffer is separate and has `out_len`
  bytes. The NTSTATUS is the driver's own, not the Win32 error it becomes. A
  warning such as `STATUS_BUFFER_OVERFLOW` counts as an `error`, with its output.
- The calls are made as SYSTEM. A request still pending after `timeout_ms` is
  cancelled; if the driver does not let go of it either, it is a `hang`.
- There is no coverage or kernel log. After a bugcheck, `kd_dump` has the stack.

## Debugging a Windows process: dbg_user

`dbg_user` runs `cdb.exe` in the guest on one process, by `pid` or `name`, or
on a `command` it starts. No debugger VM is involved, and only that process
stops.

```sh
bin/qfa call dbg_user '{"vm_id":"<id>","command":["C:\\Windows\\System32\\whoami.exe"]}'
bin/qfa call dbg_break '{"vm_id":"<id>","location":"KERNELBASE!CreateFileW"}'
bin/qfa call dbg_continue '{"vm_id":"<id>"}'
bin/qfa call dbg_command '{"vm_id":"<id>","command":"!analyze -v"}'
bin/qfa call dbg_detach '{"vm_id":"<id>"}'                    # the process runs on
```

- The guest needs the Debugging Tools for Windows (`windows-11-dbg` has them);
  `install: true` installs them, with network.
- `dbg_break`, `dbg_continue`, `dbg_interrupt`, `dbg_backtrace`,
  `dbg_registers` and `dbg_eval` (a C++ expression, `??`) are translated;
  `dbg_command` takes cdb's own commands.
- cdb's console and its symbols go over two virtio-serial ports plugged in for
  the session. Symbols come from qfa's cache, so the guest needs no network.
- Snapshots, restores and `vm_fork` detach it. Protected processes cannot be
  debugged.

## What a program or driver does: win_trace

`win_trace` runs a command in the guest under Event Tracing for Windows and
sums up what it and its children did. Nothing is installed in the guest.

```sh
bin/qfa call win_trace '{"vm_id":"<id>","shell":"C:\\app\\setup.exe /quiet"}'
bin/qfa call win_trace '{"vm_id":"<id>","again":true,"failed_only":true}'     # why does it fail?
bin/qfa call win_trace '{"vm_id":"<id>","again":true,"match":"File/Write.*\\.ini"}'
```

Without `kernel` or `providers` it records processes, image loads, files, the
registry and the network, with paths, results and times. `summary` counts the
events by kind, `trace` lists them:

```
58.118 cmd.exe(5324) 3320 Registry/QueryValue HKLM\...\Session Manager\ResourcePolicies 193us = OBJECT_NAME_NOT_FOUND
```

that is, milliseconds since the command started, process, thread, event, how
long it took and, unless it succeeded, its status. The trace stays in the
guest until the next one: `again=true` filters it in another way (`match`,
`failed_only`, `pids`, `names`, `all_processes`, `skip`) without running the
command again.

`kernel` picks other kernel events:

| | |
|---|---|
| `syscall` | system calls by name, with their status and time |
| `pool` | kernel allocations by tag; `pool_left` is what the command's processes allocated and nobody freed before the trace ended |
| `dpc` | DPCs and interrupts with their routine and time; they belong to no process, so give `all_processes` |
| `handle`, `thread`, `disk`, `memory` | handles with their object, threads, disk transfers, `VirtualAlloc` and hard page faults |
| `profile` | samples of the running code by function; needs a VM whose processor has performance counters, so not TCG or HVF |

`providers` listens to event providers: registered ones by name
(`find_providers` searches), any by GUID, and TraceLogging ones, which are
not registered, as `*Name`. A level and keywords may follow:

```sh
bin/qfa call win_trace '{"vm_id":"<id>","find_providers":"dns"}'
bin/qfa call win_trace '{"vm_id":"<id>","shell":"C:\\test.exe","providers":["*Contoso.MyDriver","Microsoft-Windows-DNS-Client:4"],"pids":[4]}'
bin/qfa call win_trace '{"vm_id":"<id>","shell":"sc start mydrv","kernel":["pool"],"names":["System"],"match":"MyTg","stacks":true}'
```

What a driver does in system threads belongs to System, PID 4, not to the
command; `other_processes` counts provider events that were left out for such
a reason. `stacks=true` records each event's kernel and user stack and
returns the most frequent, with symbols. `seconds` instead of `shell` watches
what already runs.

- Classic WPP messages (`DoTraceMessage`) show as raw data.
- System calls are the busiest events by far: `lost_events` and a note say
  when the trace could not keep up or reached `max_mb`.
- `keep_etl=true` keeps the `.etl` file as an artifact. Windows Performance
  Analyzer has no symbols for it, since the guest's image information was not
  merged into it.

## Symbols

kd's default symbol path is `srv*C:\qfa\sym*@SYMSRV@`: `@SYMSRV@` is an HTTP
symbol server that qfa-winhelper runs on 127.0.0.1 in the debugger VM,
forwarding over the file port to qfa-server, which keeps everything in
`$QFA_ROOT/symcache` and fetches misses from `QFA_SYM_UPSTREAM` (Microsoft's
server by default; `off` for offline use). The files are readable by every
user of the host, for use with other tools. Symbols therefore survive debugger
VMs, and those VMs need no network. `kd_symbols` shows the cache.

**Without a debugger**, `sym_lookup` reads the PDB itself: names (also with
`*` and `?`) to addresses, addresses to names, and source lines where the PDB
has them (your drivers'). The module is a file of a VM, a collected file, a
driver build, or a PDB's path on the symbol server:

```sh
bin/qfa call sym_lookup '{"vm_id":"<id>","module":"ntoskrnl.exe","queries":["KiSystemCall64","Psp*Notify*"]}'
bin/qfa call sym_lookup '{"vm_id":"<id>","module":"securekernel.exe","base":"0xfffff8062e429000","queries":["SkpgVerifyExtents"]}'
bin/qfa call sym_lookup '{"build_id":"<driver build>","base":"0xfffff80313370000","queries":["0xfffff80313371010"]}'
```

For a loaded kernel module of a VM, `va` is where it is now; for others
(`securekernel.exe` among them) give `base`, or use the `rva`.

## Windows Secure Kernel (VBS, VTL1)

`vm_create vbs=true` exposes VT-x to a Windows guest (qemux hides it from
Windows by default), so Windows can launch its hypervisor; `win_vbs
action=enable` turns Virtualization-Based Security on (registry +
`hypervisorlaunchtype auto`, one reboot) and reports Device Guard's state.
`action=disable` undoes both: the Windows hypervisor goes off as well, since
while it runs Windows starts the Secure Kernel whatever the registry says.
After 45 s (`wait`) `win_vbs` returns a task and goes on: `task_info` has the
result later. That is the rule for `enable` and `disable`, which reboot.
qfa's Windows VMs (stealth ones aside) boot without Secure Boot, so `win_vbs` leaves out
`RequirePlatformSecurityFeatures` (with it set to 1, VBS stays "configured,
not running").

NT's debugger cannot see VTL1, but QEMU's gdbstub sees every VTL.
`win_securekernel` finds the Secure Kernel in the guest's physical memory, in
under a minute and without kd, a reboot or the guest agent. winload writes the base
it chose into the image's header; VTL1's CR3 is the top-level page table that
leads from that base back to the header. The names come from the PDB, through
qfa's symbol cache. Secure processes (LsaIso and the like) have page tables of
their own that map the Secure Kernel as well: the message lists their CR3s, for
reading their memory. After a reset, an earlier boot's Secure Kernel may still
be in memory: qfa then takes the one whose data changes, or lists them.

With kd attached it also loads the PDB there (`.reload /f
securekernel.exe=base,size,timestamp`). Should memory not have it, or with
`reboot=true`, it turns boot debugging on and reboots once: winload prints
`SecureKernel virtual image base = 0x...` to the boot debugger, which gives
the base but not the CR3.

```sh
qfa call vm_create '{"profile":"securekernel","name":"ium"}'   # all of the below, ~6 min
qfa call win_securekernel '{"vm_id":"<id>","symbols":["IumInvokeSecureService"]}'
# -> base 0xfffff8062e429000, cr3 0x7600000, symbols {IumInvokeSecureService: 0xfffff8062e43c7f0}
qfa call mem_read '{"vm_id":"<id>","cr3":"0x7600000","addr":"0xfffff8062e43c7f0","len":64}'   # VTL1's memory, any time
qfa call dbg_attach '{"vm_id":"<id>","symbols":[{"module":"securekernel"},{"module":"nt"}]}'
qfa call dbg_break '{"vm_id":"<id>","location":"securekernel!IumInvokeSecureService"}'
qfa call dbg_continue '{"vm_id":"<id>","wait_s":180}'   # -> breakpoint-hit in VTL1
```

**Names in gdb.** gdb does not read PDBs, so `symbols` turns them into
symbol files it reads, each loaded where its module is: `securekernel` (found
in memory), `nt` and loaded drivers (`tcpip.sys`; asked of the guest agent
before gdb halts the guest), a driver build (`build_id`), or any `pdb` with
its `base`. `dbg_break` then takes `module!function`, with `+0x10` after it if
need be, or the function alone if only one module has it; `securekernel!`
gets a hardware breakpoint by itself. Stops, `info symbol`, `x/i` and `x/2gx
&NtBuildNumber` show and take the names. Set breakpoints with `dbg_break`
rather than `dbg_command break`: gdb reads a function's code before it breaks
on its name, and the page tables of the moment may not map VTL1.
`dbg_attach` again with `symbols` alone adds more to the attached gdb. The
symbols have no types, source lines or unwind data, so backtraces past the
first frame are guesses; and after a reset the modules are elsewhere, so attach
again.

Limits: hardware breakpoints only (4; software breakpoints do not work in
VTL1), single-stepping in VTL1 is unreliable (set another breakpoint and
continue), and the base changes at every boot (KASLR) but not across
`snapshot_restore`. Snapshots of a VBS VM work (6 GiB: ~60 s to save, ~40 s
to restore). The host needs nested virtualization (`kvm_intel nested=1`).
Approach from J. Jagt, *Analysis of Windows Secure Kernel security bugs*
(Radboud, 2025), and ntoseye's VBS notes.

**Secure calls.** `win_sk_trace` counts the calls NT makes into VTL1 for a
time window or while a guest command runs. It is a `dbg_trace` of
`nt!VslpEnterIumSecureMode`: a gdb hardware breakpoint logs the secure
service call number (SSCN, in `rdx`) and the caller, then goes on; names come
from the PDBs, so it needs no kd. SSCNs change between builds; this maps them
on the guest's own, and an artifact keeps every call in order:

```sh
qfa call win_sk_trace '{"vm_id":"<id>","seconds":30}'
# -> 508 calls: sscn 241 from nt!VslFastFlushSecureRangeList+0xd8, ...
qfa call win_sk_trace '{"vm_id":"<id>","shell":"sc stop beep & sc start beep"}'
```

**Any other NT function.** `dbg_trace` logs registers, memory and the caller
at up to 4 functions of loaded kernel modules, named through their PDBs, with
no kd:

```sh
qfa call dbg_trace '{"vm_id":"<id>","shell":"type C:\\Windows\\win.ini","points":[{"location":"nt!NtCreateFile"}]}'
```

**VTL1 memory after the fact.** At a VTL1 breakpoint, `dbg_registers`
gives VTL1's CR3, as `win_securekernel` does at any time; `mem_translate` and `mem_read` with `cr3` walk those page
tables later, from VTL0 (`mem_translate` shows each level's entry).

**Replaying a secure call.** `snapshot_create` while gdb holds the guest at
a breakpoint (e.g. `IumInvokeSecureService`) keeps the debugger attached
and saves that exact stop; `snapshot_restore` brings it back paused there
(the result says so): `dbg_attach`, change the input, `dbg_continue`, and
restore again. That is the loop behind snapshot-based fuzzing of the secure
call interface (Jagt §7.1; Amar & King, Black Hat 2020).

## Debugging the Windows hypervisor (hvix64)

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
