[qfa](../README.md) › Linux kernel development

# Linux kernel development

For crashes and dumps, see [crashes and memory](crashes.md).

## Building kernels and modules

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

## Debugging with gdb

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

`dbg_attach` halts the guest: until `dbg_continue` or `dbg_detach`, nothing in
it answers. `vm_status` tells: `debugger` is the gdb or cdb session, with its
target (the guest, or `dbg_user`'s process), whether that runs, and where it
stopped; `halted_by` is there while a debugger, kd included, holds the whole
guest halted.

## Symbols of a distribution's kernel: kernel_symbols

VMs made by `vm_quick_create`, cloud images and installed systems run their
distribution's kernel, whose `vmlinux` with debug information is elsewhere.
`kernel_symbols` fetches it:

```sh
bin/qfa call kernel_symbols '{"vm_id":"<id>"}'
#  -> kernel_build: "02630f13", kaslr_offset: "0x1200000", source: https://security.debian.org/...
bin/qfa call dbg_attach '{"vm_id":"<id>"}'       # names, types, source lines
bin/qfa call kernel_symbols '{"list":true}'      # what is here; remove deletes one
```

It asks debuginfod servers for the kernel's build ID (the distribution's, then
elfutils', which asks others), then looks for the debug package of Debian
(its archives, then snapshot.debian.org) or Ubuntu (Launchpad). Only a
`vmlinux` with the very build ID is taken. That is 300 MB to 2 GB to download,
once per kernel; `gc` removes what was not used for its `older_than`.

From then on `dbg_attach`, `dbg_trace`, `linux_dump`, `mem_analyze` and
`crash_report` use it by themselves for every VM that runs that kernel. They
recognize it in the guest's memory, build ID and KASLR offset, so this works
for a guest that hangs or panicked, too. For one without an agent, tell
`kernel_symbols` the `build_id`: only the debuginfod servers are asked then, as
the package's name is not known. A VM with an agent and the same kernel can
fetch it for all.

- Modules have no symbols in gdb and crash. `dbg_trace` finds their functions
  in the guest's `/proc/kallsyms`.
- The kernel's source is not fetched: lines have a file and a number.
- Volatility (`mem_analyze`) finds nothing in guests with 5-level page tables,
  which Linux uses on CPUs that have LA57, TCG's among them: `no5lvl` on the
  kernel's command line turns them off.
- `QFA_DEBUGINFOD_URLS` replaces the debuginfod servers (separated by spaces);
  `off` fetches nothing.

## Debugging a process: dbg_user

`dbg_user` puts gdb on one process of a Linux guest instead of its kernel;
the same `dbg_*` tools then work on it. Only the process stops: the guest and
its agent run on.

```sh
bin/qfa call dbg_user '{"vm_id":"<id>","name":"nginx"}'        # or "pid":123
bin/qfa call dbg_user '{"vm_id":"<id>","command":["/usr/bin/id","-u"]}'
bin/qfa call dbg_break '{"vm_id":"<id>","location":"write"}'
bin/qfa call dbg_continue '{"vm_id":"<id>"}'
bin/qfa call dbg_command '{"vm_id":"<id>","command":"thread apply all bt"}'
bin/qfa call dbg_detach '{"vm_id":"<id>"}'                    # the process runs on
```

- gdb runs on the host and `gdbserver` in the guest, over a virtio-serial port
  plugged in for the session, so a VM without network works. Only the guest's
  package `gdbserver` is needed; `install: true` installs it.
- Symbols come from the guest's own files, separate debug info under
  `/usr/lib/debug` included. gdb looks for sources on the host.
- A command starts stopped in the dynamic loader: breakpoints in its libraries
  stay pending until they load. What it prints is in the guest file `output`.
- One debugger per VM: `dbg_detach` before `dbg_attach`. Snapshots, restores
  and `vm_fork` detach it.
- Not on stealth VMs, which have no virtio-serial. For Windows guests see
  [Debugging a Windows process](windows.md#debugging-a-windows-process-dbg_user).

## Tracing with breakpoints: dbg_trace

`dbg_trace` sets breakpoints that log and go on by themselves: at each hit
the registers, gdb expressions, memory and callers you ask for. It needs no
qfa kernel: names then come from the guest's `/proc/kallsyms`, so it also
works on the distro kernels of `vm_quick_create`.

```sh
bin/qfa call dbg_trace '{"vm_id":"<id>","shell":"cat /etc/hostname","points":[
  {"location":"do_sys_openat2","log":["$rdi"],"memory":[{"addr":"$rsi","as":"str"}]},
  {"location":"ksys_read","condition":"$rdx > 4096"}]}'
```

The trace ends with `shell`, after `seconds` or at `max_hits`. The result has
the counts per point and caller and the first hits; all hits are in a JSONL
artifact. With a qfa kernel build, `log` takes C expressions (`skb->len`),
`location` a `file:line`, and `stack` gives several callers; without one, only
the direct caller, at a function's first instruction.

The guest halts at each hit, some 10 ms on an emulated VM: give hot functions
a `condition`. `trace_run` (ftrace) is much faster where function names are
enough. On macOS the VM must be created with `accel=tcg`.

## Deterministic record/replay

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

## Fault injection: fault_inject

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

## Tracing: trace_run

`trace_run` runs a command under ftrace, limited to its process (and its
children): `module` traces all functions of a loaded module as a call graph
with times (`function_graph`), `functions` takes filter patterns, `events`
tracepoints (`kmem:kmalloc`, `irq:*`) and `probes` kprobes in kprobe_events
syntax (`p:open do_sys_openat2 dfd=%di`). It returns per-function (or
per-event) counts and total time, and the raw trace. Kernels built by qfa
have the function tracers in the baseline. For Windows guests there is
[`win_trace`](windows.md#what-a-program-or-driver-does-win_trace).

## Asking a running kernel: bpf_run

`bpf_run` runs a [bpftrace](https://bpftrace.org) program in the guest, around
a command or for some seconds, and returns its maps as data: values,
histograms, and stacks as lists, the largest entries first. It answers what
`trace_run` cannot: arguments and return values, latencies, who calls what.

```sh
# which files does it open? TRACED: only the command and its children
bin/qfa call bpf_run '{"vm_id":"<id>","install":true,"shell":"nginx -t",
  "program":"tracepoint:syscalls:sys_enter_openat /TRACED/ { @[str(args.filename)] = count(); }"}'
# how long do a module's ioctls take?
bin/qfa call bpf_run '{"vm_id":"<id>","shell":"/root/test-ioctl",
  "program":"kprobe:mydrv_ioctl { @t[tid] = nsecs; } kretprobe:mydrv_ioctl /@t[tid]/ { @ns = hist(nsecs - @t[tid]); delete(@t[tid]); }"}'
# where does the guest spend its time?
bin/qfa call bpf_run '{"vm_id":"<id>","seconds":5,"program":"profile:hz:99 { @[comm, kstack(8)] = count(); }"}'
# which probes are there, with which arguments?
bin/qfa call bpf_run '{"vm_id":"<id>","list":"tracepoint:kmem:*","args":true}'
```

The guest needs bpftrace; `install=true` installs its distribution's. The
kernel needs BPF: those of distributions have it, and so do those qfa builds
since `bpf_run` exists (rebuild older ones), with type information (BTF) so
that programs can use the kernel's structures without headers.

- The command starts once the probes are attached. It runs in a cgroup of its
  own, which is what `TRACED` tests, so work that the kernel does for it in
  other threads (workqueues, interrupts) is not `TRACED`. Use it instead of
  bpftrace's `cpid`, which is not there.
- `maps` has each map as last printed; what `print` in an `interval` probe
  showed before is in `earlier`. After `timeout_s` the command is stopped and
  the maps are returned all the same.
- Hundreds of probes (`kprobe:vfs_*`, `sys_enter_*`) take long to detach, and
  the maps come after that: 20 seconds for 360.
- User stacks have names only for processes still alive when the map is
  printed, only for functions a stripped program still has symbols of, and go
  only as far as programs were built with frame pointers.

## Code coverage and fuzzing support (KCOV)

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

## Talking to a driver: ioctl_send

`ioctl_send` makes ioctls, reads and writes on a device, in order on one open
handle, without a test program. It works on Linux and Windows guests:

```sh
bin/qfa call ioctl_send '{"vm_id":"<id>","device":"/dev/mydrv","calls":[
  {"code":"0xc0107401","data":"05000000 07000000"},
  {"code":"0x40107402","data":"0000000000000000 05000000","pointers":[{"at":0,"len":64}]},
  {"op":"write","text":"go!"},{"op":"read","out_len":128}]}'
```

- Each call returns its status (errno or NTSTATUS), the return value, what the
  driver left in the buffer, and the number decoded (`_IOWR('t', 1, 16 bytes)`).
- A Linux ioctl has one buffer for input and output, as big as `data`,
  `out_len` or the size in its number, whichever is larger. `arg` passes a plain
  number instead.
- `pointers`: memory that a structure points to. qfa allocates it, puts its
  address at offset `at` of `data`, and shows what the driver wrote there.
- `past_end`: how many bytes the driver wrote after the end of a buffer.
- `kernel_log` is what the kernel printed meanwhile (Linux). `uid` makes the
  calls as another user, to test the driver's permissions.
- `coverage` reports the functions and lines that the calls reached, as `cov_run`
  does; it needs a kernel with preset `fuzz`.

When the guest crashes, the call that did it is marked `crash` and `crash_report`'s
result comes along. If the whole guest went down, qfa finds that call in its
memory, but the results of the earlier ones are lost. A call that takes longer
than `timeout_ms` is a `hang`, with the kernel stack it hangs in (Linux), and the
ones after it are not made.

The calls run in the VM itself, which stays as they leave it: `snapshot_save`
first to be able to try again. KASAN reports only the first bug of each boot.
For many inputs, use `fuzz_run`.

## Fuzzing: fuzz_run

`fuzz_run` forks a VM and fuzzes in the clones; the VM itself is not touched.
Get it ready first: a kernel with preset `fuzz` (KASAN, KCOV), the module
loaded, the test program in place. The target is a device, whose `ioctls` it
calls, writes and reads, or a command that takes the input as a file (`@@`)
or on stdin:

```sh
bin/qfa call fuzz_run '{"vm_id":"<id>","device":"/dev/qfa_fuzz","ioctls":["0x40407101","0x7102"],
  "cover":"\\[qfa_fuzz\\]","seconds":600,"module_builds":["<mod>"]}'
bin/qfa call fuzz_run '{"vm_id":"<id>","command":["/root/parse","@@"],"cover":"^ext4_","seconds":600}'
bin/qfa call task_info '{"task_id":"<task>","wait":600}'
```

Inputs that reach new code are kept and mutated further; values the kernel
compares with are tried in their place, which gets through magic numbers.
`cover` says which functions count (as in `/proc/kallsyms`).

The first sign of trouble (oops, KASAN report, WARNING, soft lockup) stops
the clone's kernel. qfa takes the input out of its memory, names the bug with
`crash_report`'s signature, goes back to the snapshot and runs the input again
by itself (`reproducible`). A bug that needs what earlier inputs left behind
does not reproduce that way. A device's input is also given as `calls`. The
corpus is an artifact: pass its `artifact_id` to go on from it.

- Coverage is of the calling thread only, not of workqueues or of processes a
  command forks.
- Without KCOV (distro kernels) inputs mutate blindly: give `seeds` and
  `dict`.
- Known bugs that crash early hide what is behind them: fix or avoid them.

`examples/linux/qfa_fuzz` is a driver with two bugs to try it on.

## Kernel bisection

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
