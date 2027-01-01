[qfa](../README.md) › Crashes and memory

# Crashes and memory

## Crash triage: crash_report and repro_run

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

`screen_capture` of a Windows blue screen gives the stop code, its name and
its parameters as text next to the image. They come from the crash event or,
where Windows reported none to QEMU (no Hyper-V enlightenments, or it still
collects its dump), from `nt!KiBugCheckData` in the guest's memory, with the
driver that Windows blames, if it does. That needs nt's PDB (downloaded once)
and is only tried when the screen is mostly of one colour. `crash_report`
reads it there too when the event has no code, while the guest is still at it.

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

## Try something and throw it away: experiment_run

`experiment_run` forks a VM, runs commands in the fork, collects what they
leave and destroys the fork. The VM itself is only paused while its state is
copied, so a dangerous experiment needs no snapshot before and no cleanup
after:

```sh
bin/qfa call experiment_run '{"vm_id":"<id>","shell":"wrmsr 0x1a0 0","keep":"crash"}'
bin/qfa call experiment_run '{"vm_id":"<id>","wait":600,
  "push":[{"build_id":"<build>","file":"hello.ko","dest":"/root/hello.ko"}],
  "steps":[{"shell":"insmod /root/hello.ko"},{"shell":"/root/test.sh > /root/out.log","timeout_s":300},{"shell":"dmesg"}],
  "files":["/root/*.log"]}'
# -> task.result: outcome, steps [{command, outcome, exit_code, stdout, stderr}], crash, artifacts
```

It is a task: after `wait` seconds (45) the call returns and `task_info` has
the result later; `task_cancel` destroys the fork and what was collected. The
commands run in order, until one fails, times out (`timeout_s`, 60; it is
killed) or the guest crashes; `keep_going` goes on after the first two. After
a crash the result has `crash_report`'s findings, and a `crash_collect`
archive is among the artifacts (`crash_memory` puts the memory in). `files`
are collected whatever the outcome, if the guest still answers. Artifacts
outlive the fork. `keep` leaves the fork for a closer look: `crash` (a Linux
guest stays paused at its panic; Windows writes its dump and reboots), `failure` (any outcome but `ok`) or `always`.
For how often something happens, `repro_run`.

## One archive per crash: crash_collect

`crash_collect` packs a crash into a `.tar.gz` that outlives the VM (an
[artifact](vms.md#commands-and-files)): `crash_report`'s result, every CPU's
registers, the memory dump, a screenshot, the serial log, the VM's events, the
loaded modules if the guest survived, and `System.map` of a qfa kernel.
`manifest.json` says what is inside, and what could not be had and why. Call
it before restoring a snapshot:

```sh
bin/qfa call events_wait '{"vm_id":"<id>","types":["crash"],"timeout_s":600}'
bin/qfa call crash_collect '{"vm_id":"<id>","note":"after the resize ioctl"}'
bin/qfa call snapshot_restore '{"vm_id":"<id>","name":"clean"}'
```

The registers and memory are those of the moment of the call. The dump
(`memory.dmp` for WinDbg, `memory.vmcore` for crash and drgn) needs up to
twice the VM's RAM in free disk while it is packed, and replaces the VM's
latest dump; `no_memory=true` leaves it out. The memory and the serial log
hold whatever the guest had in them, secrets included: mind that before
sharing an archive.

## Without an agent waiting: vm_rules

An event rule has the server act by itself. This one collects every new kind
of crash, goes back to the snapshot and runs the test again, up to 100 times:

```sh
bin/qfa call vm_rules '{"vm_id":"<id>","name":"loop","on":["crash"],"max_runs":100,"do":[
  {"action":"crash_collect","new_only":true},
  {"action":"snapshot_restore","snapshot":"clean"},
  {"action":"wait_agent"},
  {"action":"guest_exec","shell":"/root/test","timeout_s":600}]}'
bin/qfa call vm_rules '{"vm_id":"<id>"}'                               # the rules and their counts
bin/qfa call vm_rules '{"vm_id":"<id>","name":"loop","remove":true}'
```

`on` takes event classes (`crash`, `lifecycle`, ...) or types (`kernel_panic`,
`hung_task`, `shutdown`, ...), `match` a regexp on the event's detail. The
other actions are `guest_file_pull`, `vm_reset` and `vm_stop`.

- A VM's rules run one at a time, each run as a task. An event that comes
  during a run triggers nothing, unless it comes after the run restored a
  snapshot: that is the crash of the test run again.
- A rule is disabled (`disabled` says why) after `max_runs`, when an action
  fails, or when a run is cancelled. Setting it again starts it over.
- Rules rest while gdb is attached, and events from while the server was down
  trigger nothing. Clones, forks and backups do not take them along.

## Dumps of processes: proc_dump

`proc_dump` dumps one live process of the guest, by `pid` or `name`: all its
threads, registers and memory, as a core file (Linux, for gdb) or a minidump
(Windows, for WinDbg). The process is stopped only while it is copied. The
guest needs nothing but its agent: qfa brings the helper. `mini=true` leaves
out the contents of code and other read-only files.

```sh
bin/qfa call proc_dump '{"vm_id":"<id>","name":"nginx"}'
gdb /path/to/nginx <the artifact's path>
```

Memory a Linux program never touched, asked to leave out of dumps
(`MADV_DONTDUMP`) or mapped from a device is not in the core. Protected Windows
processes (such as `csrss.exe`) refuse; `kd_dump` sees them.

`proc_crash_dumps enable=true` has the guest keep a dump of every process that
crashes, and returns the path to give `guest_file_pull`. On Linux it sets
`kernel.core_pattern` until the guest reboots (cores are kept whatever
`ulimit -c` says); on Windows, Windows Error Reporting's `LocalDumps`.

## Why a process hangs: proc_stacks

`proc_stacks` shows the stack of every thread of a guest process, by `pid` or
`name`, without a debugger; the guest needs nothing but its agent. Threads with
the same stack come as one entry, the rare ones first.

```sh
bin/qfa call proc_stacks '{"vm_id":"<id>","name":"nginx"}'
```

- `wait` is what a thread waits in or for (`read(fd 3: pipe:[6820])`, a
  Windows wait reason), `waits_for` the thread that has the lock, and
  `deadlocks` the threads that wait for each other in a circle.
- `ran` tells whether the thread ran between two samples, `interval_ms`
  (default 1000) apart. All false: it hangs. True with the same stack: it
  spins, or wakes up now and then.
- The process stops for some milliseconds while its stacks are walked.

On Linux each thread has its kernel stack too, with source lines on a kernel
built by qfa. Threads in uninterruptible sleep (state D) and kernel threads
work as well. User stacks are walked with the programs' unwind tables, so
programs built without frame pointers are fine; a caller that had to be found
by its frame pointer is marked `[guessed caller]`. Names come from the symbol
tables in the guest, including `/usr/lib/debug`; a function of a stripped
library appears as `libc.so.6+0x9a5ae`. Lock owners are known for pthread
mutexes, not for condition variables or a runtime's own locks (Go, Java).
32-bit programs work too.

On Windows the names come from the PDBs, through qfa's symbol cache, or from
a PDB next to the program in the guest. Who has a lock is known for critical
sections, mutexes, `SendMessage`, ALPC and COM, not for SRW locks. In 32-bit
programs, callers of functions without a frame pointer can be missing.
Kernel stacks are read from outside the guest while it runs, without kd, so
protected processes and `System` (pid 4) have them too, but no user stacks.
A thread that is running has no kernel stack to read, nor one whose stack is
in the page file. The kernel side is
taken last; a note says if the thread ran in between.

## Is this code what is on disk: module_dump

`module_dump` compares the code and constants of a loaded module with its file
and lists every patch: address, function, the bytes before and after, and
where a hook jumps to. The module, as it is in memory, is kept as an artifact
that disassemblers load (`no_dump=true`: only compare).

```sh
bin/qfa call module_dump '{"vm_id":"<id>","module":"tcpip.sys"}'               # a driver; nt: the kernel
bin/qfa call module_dump '{"vm_id":"<id>","module":"e1000"}'                   # a Linux kernel module
bin/qfa call module_dump '{"vm_id":"<id>","name":"app.exe"}'                   # all modules of a process
bin/qfa call module_dump '{"vm_id":"<id>","name":"app.exe","module":"ntdll.dll"}'
```

- Without `module`, a process's modules are compared and none is dumped;
  `code_outside_modules` lists executable memory that belongs to none of them:
  a JIT's, or code that was unpacked or injected. `module="0x..."` dumps it.
- What loading changes is left out: relocations, imports, Control Flow Guard,
  the kernel's retpolines and randomized addresses, and on Linux
  alternatives, ftrace, static calls and jump labels. An untouched module has
  no patches. Bytes in those places are not checked, so an import table hook
  does not show up.
- Windows' system call table is checked entry by entry
  (`system call 432 goes to 0x..., was 0x...`).
- Writable data is not compared.
- Kernel memory is read from outside the guest, by its page tables, so a
  rootkit cannot hide a patch from it. The file, the module list and the
  memory of processes come from inside the guest, which one could.
- The file must be the build that is loaded. A Linux module that is not in
  `/lib/modules` needs `file=<guest path>`, unless qfa built it for this VM.
- `unread_bytes` were not in memory: paged out, or never used. win32k's memory
  is only mapped while a process of its session runs on a vCPU. A Linux
  kernel itself (vmlinux) cannot be checked, only its modules.

A dumped driver has its sections at the addresses they had; a dumped `.ko` is
linked to where it was loaded, with its symbols. Programs that unpack
themselves in place show as a section that differs nearly everywhere.

## Windows crash dumps (kd_dump)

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

## Linux crash dumps

`linux_dump` has QEMU write the VM's memory as an ELF dump (a few seconds for
4 GB, from outside the guest: no kdump, works on a panicked or wedged VM) and
analyzes it inside qfa-server with [crash](https://github.com/crash-utility/crash)
9 and [drgn](https://github.com/osandov/drgn), against the kernel build's
`vmlinux` (or a distribution's kernel's, from
[kernel_symbols](linux.md#symbols-of-a-distributions-kernel-kernel_symbols)) and the `.ko` files of `module_builds`. The dump is kept in the VM's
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
[images/linux-debian-dbg/prepare.sh](../images/linux-debian-dbg/prepare.sh)
and `image_create_from_vm`.

## Memory forensics (Volatility 3)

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

## Reading memory: mem_read

`mem_read` reads virtual or physical memory from outside the guest, without a
debugger and also after a panic. With `ranges` it reads up to 256 places in
one call (1 MiB in all), to follow the pointers of a structure or to walk
tables of one's own:

```sh
bin/qfa call mem_read '{"vm_id":"<id>","addr":"0xffffffff82a00000","len":256}'
bin/qfa call mem_read '{"vm_id":"<id>","format":"u64","cr3":"0x1ae000","ranges":[
  {"addr":"0xffffb80f12345080","len":64}, {"addr":"0xffffb80f1234a000","len":16}, {"addr":"0x7fe0000","len":4096,"phys":true}]}'
```

- A range that cannot be read has an `error` in its place; the others are
  still read. The guest runs on between them: `vm_pause` it for one instant.
- Virtual addresses are translated with what vCPU `cpu` uses at that moment,
  which changes with the process it runs. With `cr3` all ranges are read in
  the same address space.

## Searching memory: mem_search

`mem_search` finds bytes, text, pointers and regular expressions in guest
memory, without a dump. Up to 32 patterns are searched for at once:

```sh
bin/qfa call mem_search '{"vm_id":"<id>","patterns":[{"text":"password=","ignore_case":true}]}'
bin/qfa call mem_search '{"vm_id":"<id>","name":"nginx","patterns":[{"hex":"48 8b ?? 05"},{"regexp":"key=[0-9a-f]{32}"}]}'
bin/qfa call mem_search '{"vm_id":"<id>","patterns":[{"pointer":"0xffff888004a1c000","span":512}]}'
```

- Where: all physical memory by default; a virtual range with `addr` and
  `len`; an address space with `cr3`; one process with `pid` or `name`.
- All but the last are read from outside the guest, also after a panic. The
  guest runs on, so memory that changes meanwhile may be missed; pause it for
  an exact answer. What is swapped out is not found.
- `text` is found as UTF-8 and UTF-16. `pointer` finds aligned 64-bit values
  that point to an address, or with `span` anywhere into an object.
- Each hit has its address and a hexdump. `limit` hits are listed per pattern,
  all are counted. In physical memory a match that spans two pages of a
  process may be missed: use `pid` or `cr3`.
- YARA rules: `mem_analyze` with the plugin `yarascan`, on a dump.

## Memory diffs and packet capture

`mem_diff` shows what changed in guest memory, before and after a command
(`shell`) or between snapshots (`from`, `to`; default now, and the VM
returns to its current state afterwards), for regions given as kernel
symbols (`jiffies`, `my_dev+0x40`), virtual or physical addresses: changed
byte runs and changed 64-bit values. "Which fields did this IOCTL touch?"

`net_capture` records a VM's traffic from QEMU (`filter-dump`, invisible to
the guest) into a pcap file and summarizes it: protocols, flows, and the
first packets one line each. With `shell` it captures around a command;
otherwise `action` `start` and `stop`. The pcap opens in Wireshark.

## Session timeline

`session_timeline` (and the **Timeline** button on a VM's page in the web
UI, `/ui/api/vms/<id>/timeline?format=html|md|json`) exports what happened
to a VM for a human: every agent tool call about it, from the audit log,
with arguments, duration and errors, and its events (crashes, reboots,
snapshots, devices) in time order. Both survive server restarts: each VM
keeps its last 1000 events in `vms/<id>/events.jsonl` (sequence numbers
continue, so `events_wait` cursors stay valid), and the audit log rotates
at 64 MiB (`audit.jsonl.1` to `.3`), which the timeline reads too.
