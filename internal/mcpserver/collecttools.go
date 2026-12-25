package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
	"qfa/internal/bpf"
	"qfa/internal/vmm"
)

// Files collected from VMs: guest files, memory dumps, packet captures.

type pullIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Path     string `json:"path" jsonschema:"absolute guest path; * and ? match several files (at most 64), e.g. C:\\Windows\\Minidump\\*.dmp"`
	Offset   int64  `json:"offset,omitempty" jsonschema:"start at this byte"`
	MaxBytes int64  `json:"max_bytes,omitempty" jsonschema:"per file; default 16 GiB. A file cut short has truncated=true"`
	Note     string `json:"note,omitempty" jsonschema:"a note kept with the files"`
	Wait     *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type artifactSaveIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	What string `json:"what" jsonschema:"dump (the latest memory dump of kd_dump, linux_dump or mem_analyze) or capture (net_capture's pcap files)"`
	Note string `json:"note,omitempty" jsonschema:"a note kept with the files"`
	Wait *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type artifactListIn struct {
	VMID string `json:"vm_id,omitempty" jsonschema:"only this VM's files (also a destroyed VM's id)"`
}

type artifactListOut struct {
	Artifacts []vmm.Artifact `json:"artifacts"`
	Bytes     int64          `json:"total_bytes"`
}

type artifactIDIn struct {
	ArtifactID string `json:"artifact_id" jsonschema:"from artifact_list"`
}

type procDumpIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	PID  int    `json:"pid,omitempty" jsonschema:"the process"`
	Name string `json:"name,omitempty" jsonschema:"or its name, when only one process has it"`
	Mini bool   `json:"mini,omitempty" jsonschema:"a small dump: threads, stacks and data, without the contents of code and other read-only files (default: all its memory)"`
	Note string `json:"note,omitempty" jsonschema:"a note kept with the dump"`
	Wait *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type procStacksIn struct {
	VMID         string   `json:"vm_id" jsonschema:"VM id"`
	PID          int      `json:"pid,omitempty" jsonschema:"the process (on Linux a kernel thread too, on Windows 4 for System)"`
	Name         string   `json:"name,omitempty" jsonschema:"or its name, when only one process has it"`
	IntervalMS   *int     `json:"interval_ms,omitempty" jsonschema:"take a second sample this much later and tell which threads ran in between (default 1000, 0: one sample, max 60000)"`
	Frames       int      `json:"frames,omitempty" jsonschema:"per stack (default 64, max 512)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"Linux: module builds to resolve kernel frames with, as in crash_report"`
}

type kernelSymbolsIn struct {
	VMID    string `json:"vm_id,omitempty" jsonschema:"VM id (Linux) whose running kernel's symbols to fetch"`
	BuildID string `json:"build_id,omitempty" jsonschema:"the kernel's GNU build ID, for a guest without an agent (default: the guest is asked)"`
	List    bool   `json:"list,omitempty" jsonschema:"only list the kernel symbols that are here"`
	Remove  string `json:"remove,omitempty" jsonschema:"delete these symbols (the kernel_build of a listed one)"`
	Wait    *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 300, 0: return the task at once, max 600); then follow it with task_info"`
}

type kernelSymbolsOut struct {
	Task    *vmm.Task           `json:"task,omitempty"`
	Symbols []vmm.KernelSymbols `json:"symbols,omitempty"`
	OK      bool                `json:"ok,omitempty"`
}

type bpfRunIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id (Linux)"`
	Program  string `json:"program,omitempty" jsonschema:"the program, in bpftrace's language, e.g. kprobe:vfs_read /TRACED/ { @[kstack(5)] = count(); }. TRACED is true for the command in shell and all its children"`
	Shell    string `json:"shell,omitempty" jsonschema:"a command (/bin/sh -c) to run once the probes are there; the program ends with it"`
	Seconds  int    `json:"seconds,omitempty" jsonschema:"instead of a command: watch the guest for this long (max 600)"`
	List     string `json:"list,omitempty" jsonschema:"run nothing, list the probes there are: tracepoint:net:*, kprobe:vfs_*, uprobe:/bin/bash:*; or the fields of a type: struct sock"`
	Args     bool   `json:"args,omitempty" jsonschema:"with list: the probes' arguments, too"`
	Install  bool   `json:"install,omitempty" jsonschema:"install bpftrace from the guest's distribution if it is missing (the VM needs a network)"`
	Unsafe   bool   `json:"unsafe,omitempty" jsonschema:"allow system(), override() and signal() in the program"`
	Top      int    `json:"top,omitempty" jsonschema:"entries returned per map, the largest first (default 50, max 1000)"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"cap on what printf and the like return (default 32768, max 1 MiB)"`
	TimeoutS int    `json:"timeout_s,omitempty" jsonschema:"the command is stopped after this long, and the maps are returned as they are then (default 60, max 1800)"`
	Wait     *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 120, 0: return the task at once, max 600); then follow it with task_info"`
}

type bpfRunOut struct {
	Task   *vmm.Task `json:"task,omitempty"`
	Probes []string  `json:"probes,omitempty"`
}

type winTraceIn struct {
	VMID      string   `json:"vm_id" jsonschema:"VM id (Windows)"`
	Shell     string   `json:"shell,omitempty" jsonschema:"the command to trace, run with cmd.exe /c; its processes and their children are shown"`
	Seconds   int      `json:"seconds,omitempty" jsonschema:"instead of a command: trace what runs already for this long (with pids, names or all_processes; max 600)"`
	Again     bool     `json:"again,omitempty" jsonschema:"no new trace: look at the last one again, with other all_processes, pids, names, match, failed_only, skip"`
	Kernel    []string `json:"kernel,omitempty" jsonschema:"kernel events: process, thread, image (loads), syscall, file, registry, network, disk, memory (VirtualAlloc, hard page faults), dpc (DPCs and interrupts, with their routine and time), profile (samples of what runs), pool (kernel allocations by tag, and what was not freed), handle. Default, when there are no providers either: process, image, file, registry, network"`
	Providers []string `json:"providers,omitempty" jsonschema:"event providers, NAME[:LEVEL[:KEYWORDS]]: a registered name (Microsoft-Windows-DNS-Client), a {GUID}, or *Name for a TraceLogging provider; level 1-5 (default 5), keywords such as 0x10 (default all)"`
	Find      *string  `json:"find_providers,omitempty" jsonschema:"trace nothing, list the registered providers that match this regexp"`
	Stacks    bool     `json:"stacks,omitempty" jsonschema:"record the kernel and user stack of each event and show the most frequent ones"`
	All       bool     `json:"all_processes,omitempty" jsonschema:"show the events of all processes, not only the command's"`
	PIDs      []int    `json:"pids,omitempty" jsonschema:"show these processes too (4: System, for what drivers do in their own threads)"`
	Names     []string `json:"names,omitempty" jsonschema:"or processes of these names"`
	Match     string   `json:"match,omitempty" jsonschema:"only events whose line in the trace matches this regexp (case ignored), in summary and stacks too"`
	Failed    bool     `json:"failed_only,omitempty" jsonschema:"only operations that failed (system calls, files, registry)"`
	Skip      int      `json:"skip,omitempty" jsonschema:"leave out this many events at the start of trace (next_skip of an earlier result)"`
	KeepETL   bool     `json:"keep_etl,omitempty" jsonschema:"keep the .etl file as an artifact, for other tools"`
	Note      string   `json:"note,omitempty" jsonschema:"what this trace is, kept with the artifact"`
	MaxBytes  int      `json:"max_bytes,omitempty" jsonschema:"cap on the trace returned (default 32768, max 1 MiB)"`
	MaxMB     int      `json:"max_mb,omitempty" jsonschema:"cap on the trace file in the guest (default 256, max 4096)"`
	TimeoutS  int      `json:"timeout_s,omitempty" jsonschema:"the command is ended after this long (default 60, max 1800)"`
	Wait      *int     `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 120, 0: return the task at once, max 600); then follow it with task_info"`
}

type winTraceOut struct {
	Task      *vmm.Task `json:"task,omitempty"`
	Providers []string  `json:"providers,omitempty"`
}

type moduleDumpIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	Module string `json:"module,omitempty" jsonschema:"the module: a file name (tcpip.sys, nt, e1000, libc.so.6, notepad.exe), a path, or an address in it, 0x... In a process an address outside of the modules dumps that memory region; without module, all the process's modules are compared and none is dumped"`
	PID    int    `json:"pid,omitempty" jsonschema:"a program or library of this process (default: a kernel module)"`
	Name   string `json:"name,omitempty" jsonschema:"or of the only process with this name"`
	File   string `json:"file,omitempty" jsonschema:"Linux kernel modules that are not in /lib/modules: the guest path of the .ko"`
	NoDump bool   `json:"no_dump,omitempty" jsonschema:"only compare"`
	Note   string `json:"note,omitempty" jsonschema:"a note kept with the dump"`
	Wait   *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type procCrashIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	Enable bool   `json:"enable" jsonschema:"true: keep a dump of every process that crashes from now on; false: as before"`
}

type crashCollectIn struct {
	VMID         string   `json:"vm_id" jsonschema:"VM id"`
	Seq          int64    `json:"seq,omitempty" jsonschema:"the crash event's seq (default: the latest crash)"`
	NoMemory     bool     `json:"no_memory,omitempty" jsonschema:"leave out the memory dump, by far the largest part (it takes the VM's RAM in disk while it is made, and replaces the VM's latest dump)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"Linux: module builds to resolve the stack with, as in crash_report"`
	Note         string   `json:"note,omitempty" jsonschema:"a note kept with the archive"`
	Wait         *int     `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type symLookupIn struct {
	VMID       string   `json:"vm_id,omitempty" jsonschema:"with module: the Windows VM"`
	Module     string   `json:"module,omitempty" jsonschema:"a file of the VM: a path, or a name in System32 or its drivers directory, e.g. ntoskrnl.exe, securekernel.exe, tcpip.sys"`
	ArtifactID string   `json:"artifact_id,omitempty" jsonschema:"or a collected PE image (guest_file_pull)"`
	BuildID    string   `json:"build_id,omitempty" jsonschema:"or a build_windows_driver build"`
	PDB        string   `json:"pdb,omitempty" jsonschema:"or the PDB's symbol server path, <name>.pdb/<GUID><age>"`
	Base       string   `json:"base,omitempty" jsonschema:"the module's address, hex (default for a loaded kernel module of the VM: where it is); e.g. win_securekernel's base"`
	Queries    []string `json:"queries" jsonschema:"symbol names (NtCreateFile, nt!KiSystemCall64, Skpg*) and hex addresses (0x...: in the loaded module, or relative to its base)"`
	Limit      int      `json:"limit,omitempty" jsonschema:"matches per name with * or ? (default 50, max 1000)"`
}

// hexBase reads a module's address, as kd prints it too; "" is 0.
func hexBase(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ReplaceAll(s, "`", ""), "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("base: %q is not a hex address", s)
	}
	return v, nil
}

// driverImage is the .sys of a Windows driver build.
func (s *Server) driverImage(id string) (string, error) {
	st, err := s.bld.Get(id)
	if err != nil {
		return "", err
	}
	if f := st.Artifacts[st.Name+".sys"]; f != "" {
		return f, nil
	}
	return "", fmt.Errorf("build %s has no .sys", id)
}

func collectWait(w *int) int {
	if w == nil {
		return 30
	}
	return min(max(*w, 0), 600)
}

// MayUseArtifact checks the caller of ctx may do need with a collected
// file: as on its VM or, once that is gone, by the owner and shares it had.
func (s *Server) MayUseArtifact(ctx context.Context, a *vmm.Artifact, need auth.Role) error {
	return s.mayUseArtifact(auth.From(ctx), a, need)
}

func (s *Server) mayUseArtifact(id *auth.Identity, a *vmm.Artifact, need auth.Role) error {
	if id == nil || id.Everything() {
		return nil
	}
	if _, err := s.mgr.Get(a.VM); err == nil {
		return s.mayUse(id, a.VM, need)
	}
	if r := id.VMRole(a.Owner, a.Shares); r == "" || !r.AtLeast(need) {
		return fmt.Errorf("%w: %s may not use artifact %s", auth.ErrDenied, id.User, a.ID)
	}
	return nil
}

func (s *Server) registerCollect() {
	addTool(s, &mcp.Tool{Name: "guest_file_pull", Description: "Copy files of any size out of the guest (kernels, drivers, crash dumps, logs) through the guest agent and keep them on the qfa host as artifacts: with SHA-256, a note and the VM's latest crash event, even after the VM is destroyed. A task; its result has each artifact's id and host path. For a short text file, guest_file_read."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in pullIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.PullFiles(ctx, in.VMID, vmm.PullOptions{Path: in.Path, Offset: in.Offset, MaxBytes: in.MaxBytes, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "artifact_save", Description: "Keep a VM's latest memory dump or its packet captures as artifacts: the next dump or capture replaces them otherwise, and they go with the VM. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactSaveIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.SaveArtifact(ctx, in.VMID, in.What, in.Note)
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "proc_dump", Description: "Dump one guest process, live, as an artifact: a core file (Linux, for gdb) or a minidump (Windows, for WinDbg), with all threads and memory. The process stops only while it is copied. Needs nothing in the guest but the agent. Not for protected Windows processes (kd_dump sees those). For processes that crash: proc_crash_dumps. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in procDumpIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.ProcDump(ctx, in.VMID, vmm.ProcDumpOptions{PID: in.PID, Name: in.Name, Mini: in.Mini, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "proc_stacks", Description: "Why does this process hang? The stack of every thread of a guest process, with names and source lines where there are symbols, threads with the same stack together: what each waits in (system call and file, wait reason), the thread that has the lock it waits for, deadlocks, and whether it ran between two samples. The kernel stacks too, on Linux also of threads in uninterruptible sleep, on Windows also of protected processes and System (pid 4). The process stops for a moment only. Needs nothing in the guest but the agent; no debugger."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in procStacksIn) (*mcp.CallToolResult, *vmm.ProcStacks, error) {
			o := vmm.ProcStacksOptions{PID: in.PID, Name: in.Name, Interval: time.Second, Frames: in.Frames, ModuleBuilds: in.ModuleBuilds}
			if in.IntervalMS != nil {
				o.Interval = time.Duration(min(max(*in.IntervalMS, 0), 60000)) * time.Millisecond
			}
			r, err := s.mgr.ProcStacks(ctx, in.VMID, o)
			return nil, r, err
		})
	addTool(s, &mcp.Tool{Name: "kernel_symbols", Description: "Fetch the vmlinux with debug information of the kernel a Linux VM runs when qfa did not build it (vm_quick_create, cloud images, installed systems): from debuginfod servers by build ID, or the debug package of Debian or Ubuntu; 300 MB to 2 GB, a minute or more, once per kernel. From then on dbg_attach (names, types, source lines, KASLR undone), dbg_trace, linux_dump, mem_analyze and crash_report use it for every VM that runs that kernel, recognized by its memory. list shows what is here, remove deletes. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kernelSymbolsIn) (*mcp.CallToolResult, kernelSymbolsOut, error) {
			n := 0
			for _, x := range []bool{in.VMID != "", in.List, in.Remove != ""} {
				if x {
					n++
				}
			}
			switch {
			case n != 1:
				return nil, kernelSymbolsOut{}, errors.New("give one of vm_id, list and remove")
			case in.List:
				return nil, kernelSymbolsOut{Symbols: s.mgr.KernelSymbolsList(), OK: true}, nil
			case in.Remove != "":
				err := adminOnly(ctx, "delete kernel symbols, which all users share")
				if err == nil {
					err = s.mgr.RemoveKernelSymbols(in.Remove)
				}
				return nil, kernelSymbolsOut{OK: err == nil}, err
			}
			t, err := s.mgr.FetchKernelSymbols(ctx, in.VMID, vmm.KernelSymbolsOptions{BuildID: strings.ToLower(in.BuildID)})
			if err != nil {
				return nil, kernelSymbolsOut{}, err
			}
			wait := 300
			if in.Wait != nil {
				wait = collectWait(in.Wait)
			}
			t, err = s.waitTask(ctx, t, wait)
			return nil, kernelSymbolsOut{Task: t}, err
		})
	addTool(s, &mcp.Tool{Name: "bpf_run", Description: "Ask a running Linux kernel anything: runs a bpftrace program in the guest around a command, or for some seconds, and returns its maps as structured data (counts, histograms, stacks as lists, largest first), what it printed, and the command's result. For questions trace_run cannot answer: arguments and return values, latency histograms, who calls what with which stack, user-space functions (uprobe), CPU profiles (profile:hz:99). Write TRACED in a filter to see only the command and its children: tracepoint:syscalls:sys_enter_openat /TRACED/ { @[str(args.filename)] = count(); }. list shows the probes there are. Needs bpftrace in the guest (install=true) and a kernel with BPF: distributions' and those qfa builds. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in bpfRunIn) (*mcp.CallToolResult, bpfRunOut, error) {
			if in.List != "" {
				if in.Program != "" || in.Shell != "" || in.Seconds != 0 {
					return nil, bpfRunOut{}, errors.New("list runs nothing: leave out program, shell and seconds")
				}
				l, err := s.mgr.BPFProbes(ctx, in.VMID, in.List, in.Args, 200)
				return nil, bpfRunOut{Probes: l}, err
			}
			t, err := s.mgr.BPFRun(ctx, in.VMID, vmm.BPFOptions{Install: in.Install, Spec: bpf.Spec{Program: in.Program, Shell: in.Shell, Seconds: min(max(in.Seconds, 0), 600), Unsafe: in.Unsafe,
				Top: capInt(in.Top, 50, 1000), MaxBytes: capInt(in.MaxBytes, 32<<10, 1<<20), TimeoutS: capInt(in.TimeoutS, 60, 1800)}})
			if err != nil {
				return nil, bpfRunOut{}, err
			}
			wait := 120
			if in.Wait != nil {
				wait = collectWait(in.Wait)
			}
			t, err = s.waitTask(ctx, t, wait)
			return nil, bpfRunOut{Task: t}, err
		})
	addTool(s, &mcp.Tool{Name: "win_trace", Description: "What does this command do? Runs it in a Windows guest under Event Tracing for Windows and sums up its events, and those of its children: files, registry keys, network, image loads with paths, results and times; on request system calls (by name), kernel pool by tag with what was not freed, DPC and interrupt routines, handles, a CPU profile, and any provider's events, such as a driver's own (find_providers lists them). stacks shows where they come from, with symbols. failed_only is the quick way to why a program fails. Then again=true looks at the same trace in another way without running the command again. Needs nothing in the guest but the agent. Drivers' events from worker threads are System's: pids [4]. A task. For Linux: trace_run."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winTraceIn) (*mcp.CallToolResult, winTraceOut, error) {
			if in.Find != nil {
				l, err := s.mgr.EventProviders(ctx, in.VMID, *in.Find)
				return nil, winTraceOut{Providers: l}, err
			}
			t, err := s.mgr.WinTrace(ctx, in.VMID, vmm.WinTraceOptions{Shell: in.Shell, Seconds: min(max(in.Seconds, 0), 600), Again: in.Again, Kernel: in.Kernel, Providers: in.Providers,
				Stacks: in.Stacks, All: in.All, PIDs: in.PIDs, Names: in.Names, Match: in.Match, Failed: in.Failed, Skip: max(in.Skip, 0), KeepETL: in.KeepETL, Note: in.Note,
				MaxBytes: capInt(in.MaxBytes, 32<<10, 1<<20), MaxMB: capInt(in.MaxMB, 256, 4096), Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second})
			if err != nil {
				return nil, winTraceOut{}, err
			}
			wait := 120
			if in.Wait != nil {
				wait = collectWait(in.Wait)
			}
			t, err = s.waitTask(ctx, t, wait)
			return nil, winTraceOut{Task: t}, err
		})
	addTool(s, &mcp.Tool{Name: "module_dump", Description: "Is this code what is on disk? Takes a loaded module out of memory (a Windows driver or nt, a Linux kernel module, a program or library of a process), compares its code and constants with its file, and keeps it as an artifact that disassemblers load. Lists every patch: address, function, the bytes before and after, and where a hook jumps to. What loading changes (relocations, imports, the kernel's own patching) is left out. For a process without module: checks all of its modules and lists executable memory outside of them (unpacked or injected code, JITs), which module=0x... then dumps. Kernel memory is read from outside the guest. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in moduleDumpIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.ModuleDump(ctx, in.VMID, vmm.ModuleDumpOptions{Module: in.Module, PID: in.PID, Name: in.Name, File: in.File, NoDump: in.NoDump, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "proc_crash_dumps", Description: "Have the guest keep a dump of every user process that crashes (Linux: kernel.core_pattern, until it reboots; Windows: Windows Error Reporting's LocalDumps), or stop that. Returns the path to give guest_file_pull."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in procCrashIn) (*mcp.CallToolResult, *vmm.CrashDumps, error) {
			r, err := s.mgr.ProcCrashDumps(ctx, in.VMID, in.Enable)
			return nil, r, err
		})
	addTool(s, &mcp.Tool{Name: "crash_collect", Description: "Pack a crash into one archive (.tar.gz) kept as an artifact: crash_report, the registers of every CPU, the memory dump, a screenshot, the serial log, the events, the loaded modules if the guest survived, and System.map of a qfa kernel. manifest.json lists what is in it and what could not be had, and why. Call it before restoring a snapshot. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in crashCollectIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.CrashCollect(ctx, in.VMID, vmm.CrashCollectOptions{Seq: in.Seq, Memory: !in.NoMemory, ModuleBuilds: in.ModuleBuilds, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "sym_lookup", Description: "Windows symbols without a debugger: names to addresses, addresses to names (and source lines, for private PDBs such as your drivers'), from the module's PDB, fetched through qfa's symbol cache. For a loaded kernel module of a running VM the addresses are the live ones."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in symLookupIn) (*mcp.CallToolResult, *vmm.SymLookupResult, error) {
			o := vmm.SymLookupOptions{VM: in.VMID, Module: in.Module, ArtifactID: in.ArtifactID, PDB: in.PDB, Queries: in.Queries, Limit: min(in.Limit, 1000)}
			var err error
			if o.Base, err = hexBase(in.Base); err != nil {
				return nil, nil, err
			}
			if in.BuildID != "" {
				if o.Image, err = s.driverImage(in.BuildID); err != nil {
					return nil, nil, err
				}
			}
			r, err := s.mgr.SymLookup(ctx, o)
			return nil, r, err
		})
	addTool(s, &mcp.Tool{Name: "artifact_list", Description: "Files collected from VMs (guest_file_pull, artifact_save, proc_dump, crash_collect), newest first: id, VM, kind, name, source, size, SHA-256, note and host path. GET /ui/api/artifacts/<id> downloads one.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactListIn) (*mcp.CallToolResult, artifactListOut, error) {
			list, err := s.mgr.Artifacts(in.VMID)
			if err != nil {
				return nil, artifactListOut{}, err
			}
			out := artifactListOut{Artifacts: slices.DeleteFunc(list, func(a vmm.Artifact) bool {
				return s.MayUseArtifact(ctx, &a, auth.Viewer) != nil
			})}
			for _, a := range out.Artifacts {
				out.Bytes += a.Size
			}
			return nil, out, nil
		})
	addTool(s, &mcp.Tool{Name: "artifact_delete", Description: "Delete a collected file. Nothing else does: neither gc nor destroying the VM.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactIDIn) (*mcp.CallToolResult, okOut, error) {
			err := s.mgr.DeleteArtifact(in.ArtifactID)
			return nil, okOut{OK: err == nil}, err
		})
}
