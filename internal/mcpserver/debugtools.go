package mcpserver

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/memscan"
	"qfa/internal/vmm"
)

type dbgAttachIn struct {
	VMID         string         `json:"vm_id" jsonschema:"VM id"`
	KernelBuild  string         `json:"kernel_build,omitempty" jsonschema:"kernel build whose vmlinux to load (default: the build the VM booted, or its distribution's kernel if kernel_symbols fetched it)"`
	ModuleBuilds []string       `json:"module_builds,omitempty" jsonschema:"module build ids whose .ko symbols lx-symbols should load (also for modules loaded later)"`
	Symbols      []dbgSymbolsIn `json:"symbols,omitempty" jsonschema:"Windows modules whose symbols to load from their PDBs, so that dbg_break takes module!function and stops show names; securekernel is found in memory, others through the guest agent, unless base is given"`
}

type dbgSymbolsIn struct {
	Module  string `json:"module,omitempty" jsonschema:"securekernel, nt, or a loaded driver's file name, e.g. tcpip.sys"`
	BuildID string `json:"build_id,omitempty" jsonschema:"or a build_windows_driver build"`
	PDB     string `json:"pdb,omitempty" jsonschema:"or the PDB's symbol server path, <name>.pdb/<GUID><age>; needs base"`
	Base    string `json:"base,omitempty" jsonschema:"the module's address, hex (default: where it is loaded now)"`
}

type dbgUserIn struct {
	VMID    string   `json:"vm_id" jsonschema:"Linux VM id (guest agent up)"`
	PID     int      `json:"pid,omitempty" jsonschema:"attach to this process"`
	Name    string   `json:"name,omitempty" jsonschema:"attach to the process of this name (comm, or its executable's file name)"`
	Command []string `json:"command,omitempty" jsonschema:"start this program with its arguments and stop it at its first instruction, before its libraries load"`
	Install bool     `json:"install,omitempty" jsonschema:"install gdbserver with the guest's package manager if it is missing (needs network)"`
}

type dbgRef struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
}

type dbgCommandIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Command  string `json:"command" jsonschema:"gdb CLI command, e.g. 'bt full', 'info registers rip', 'x/16gx $rsp', 'p *current', 'lx-dmesg', 'lx-ps', 'lx-lsmod', 'next', 'finish'"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"if the command resumes the guest (next, step, finish, continue...), wait this long for it to stop (default 10, max 3600)"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"cap on output (default 16384, max 262144)"`
}

type dbgBreakIn struct {
	VMID      string `json:"vm_id" jsonschema:"VM id"`
	Location  string `json:"location" jsonschema:"function, file:line or *address; with symbols loaded by dbg_attach, module!function[+0xoffset] (securekernel! ones always get a hardware breakpoint); unknown locations stay pending (e.g. functions of modules not loaded yet)"`
	Hardware  bool   `json:"hardware,omitempty" jsonschema:"use a hardware breakpoint (limited to 4)"`
	Temporary bool   `json:"temporary,omitempty" jsonschema:"delete after the first hit"`
	Condition string `json:"condition,omitempty" jsonschema:"C condition, e.g. 'pid == 1'"`
}

type dbgContinueIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"how long to wait for a stop (breakpoint, fault...) before returning with state=running (default 30, max 3600)"`
}

type dbgBtIn struct {
	VMID  string `json:"vm_id" jsonschema:"VM id"`
	Limit int    `json:"limit,omitempty" jsonschema:"max frames (default 32, max 256)"`
}

type dbgBtOut struct {
	Frames []vmm.Frame `json:"frames"`
}

type dbgRegsIn struct {
	VMID  string   `json:"vm_id" jsonschema:"VM id"`
	Names []string `json:"names,omitempty" jsonschema:"only these registers (default: general purpose, segment and control registers)"`
}

type dbgRegsOut struct {
	Registers map[string]string `json:"registers"`
}

type dbgEvalIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	Expr string `json:"expr" jsonschema:"C expression evaluated in the selected frame, e.g. 'current->comm' or '*(struct list_head *)0xffff...'"`
}

type dbgEvalOut struct {
	Value string `json:"value"`
}

type memRangeIn struct {
	Addr string `json:"addr" jsonschema:"as the call's addr"`
	Len  int    `json:"len" jsonschema:"bytes to read"`
	Phys bool   `json:"phys,omitempty" jsonschema:"this one is a physical address"`
	CR3  string `json:"cr3,omitempty" jsonschema:"page tables for this one (default: the call's cr3)"`
}

type memReadIn struct {
	VMID   string       `json:"vm_id" jsonschema:"VM id"`
	Addr   string       `json:"addr,omitempty" jsonschema:"hex address, or kernel symbol[+offset] (resolved with the VM kernel build's System.map)"`
	Len    int          `json:"len,omitempty" jsonschema:"bytes to read (max 1048576)"`
	Ranges []memRangeIn `json:"ranges,omitempty" jsonschema:"instead of addr and len: several places in one call (at most 256, 1048576 bytes in all). One that cannot be read has an error in its place, the others are still read"`
	Phys   bool         `json:"phys,omitempty" jsonschema:"treat addr as a guest physical address"`
	CPU    int          `json:"cpu,omitempty" jsonschema:"vCPU whose page tables translate virtual addresses (default 0)"`
	CR3    string       `json:"cr3,omitempty" jsonschema:"hex CR3: translate with these page tables instead of a vCPU's current ones, e.g. the Secure Kernel's (VTL1) CR3 from dbg_registers at a VTL1 breakpoint, or another process's directory base"`
	Format string       `json:"format,omitempty" jsonschema:"hexdump (default), u64 (little-endian words) or base64"`
}

type memPatternIn struct {
	Hex        string `json:"hex,omitempty" jsonschema:"bytes, e.g. '48 8b ?? 05'; ? is any hex digit"`
	Text       string `json:"text,omitempty" jsonschema:"text, looked for as UTF-8 and as UTF-16"`
	Pointer    string `json:"pointer,omitempty" jsonschema:"hex address or kernel symbol: aligned 64-bit values that hold it (who points to this?)"`
	Regexp     string `json:"regexp,omitempty" jsonschema:"regular expression (Go syntax), for text; matches up to 1024 bytes"`
	Span       uint64 `json:"span,omitempty" jsonschema:"pointer: also pointers into the span bytes from there on, e.g. an object's size"`
	IgnoreCase bool   `json:"ignore_case,omitempty" jsonschema:"text: ignore the case of ASCII letters"`
}

type memSearchIn struct {
	VMID     string         `json:"vm_id" jsonschema:"VM id"`
	Patterns []memPatternIn `json:"patterns" jsonschema:"what to look for, 1 to 32; each has one of hex, text, pointer and regexp"`
	PID      int            `json:"pid,omitempty" jsonschema:"search this guest process's memory"`
	Name     string         `json:"name,omitempty" jsonschema:"or that of the process with this name"`
	Addr     string         `json:"addr,omitempty" jsonschema:"with len: search this virtual range (hex or kernel symbol[+offset])"`
	Len      uint64         `json:"len,omitempty" jsonschema:"bytes from addr on; what is not mapped is skipped"`
	Phys     bool           `json:"phys,omitempty" jsonschema:"addr is a guest physical address"`
	CR3      string         `json:"cr3,omitempty" jsonschema:"hex CR3: the address space that addr is in; without addr, all of its user half"`
	CPU      int            `json:"cpu,omitempty" jsonschema:"without cr3: vCPU whose page tables translate addr (default 0)"`
	Limit    int            `json:"limit,omitempty" jsonschema:"hits listed per pattern (default 20, max 500); all are counted"`
	Context  int            `json:"context,omitempty" jsonschema:"bytes shown from each hit on (default 48, max 512)"`
	Wait     *int           `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type memReadOut struct {
	memData
	Ranges []memData `json:"ranges,omitempty"` // in the order asked for
}

type memData struct {
	Addr string   `json:"addr,omitempty"`
	Len  int      `json:"len,omitempty"`
	Err  string   `json:"error,omitempty"`
	Dump string   `json:"hexdump,omitempty"`
	U64  []string `json:"u64,omitempty"`
	B64  string   `json:"base64,omitempty"`
}

func (s *Server) registerDebug() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}

	addTool(s, &mcp.Tool{Name: "dbg_attach", Description: "Attach gdb to the VM's gdbstub (the guest halts until dbg_continue or dbg_detach). Loads vmlinux and the Linux gdb scripts (lx-dmesg, lx-ps, lx-lsmod, lx-symbols...) from the kernel build. Works on a panicked VM too, to inspect the crash state. Windows: symbols loads modules' PDBs, e.g. [{\"module\":\"securekernel\"},{\"module\":\"nt\"}]; called again with symbols alone, it adds them to the attached gdb."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgAttachIn) (*mcp.CallToolResult, *vmm.AttachResult, error) {
			var dirs []string
			for _, id := range in.ModuleBuilds {
				st, err := s.bld.Get(id)
				if err != nil {
					return nil, nil, err
				}
				if st.Kind != "module" {
					return nil, nil, fmt.Errorf("build %s is not a module build", id)
				}
				dirs = append(dirs, st.ArtifactDir)
			}
			o := vmm.AttachOptions{KernelBuild: in.KernelBuild, ModuleDirs: dirs}
			for _, x := range in.Symbols {
				y := vmm.ModuleSymbols{Module: x.Module, PDB: x.PDB}
				var err error
				if y.Base, err = hexBase(x.Base); err != nil {
					return nil, nil, err
				}
				if x.BuildID != "" {
					if y.Image, err = s.driverImage(x.BuildID); err != nil {
						return nil, nil, err
					}
				}
				o.Symbols = append(o.Symbols, y)
			}
			res, err := s.mgr.DebugAttach(ctx, in.VMID, o)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_user", Description: "Debug one process of a guest: attach to it by pid or name, or start a command. Linux: gdb runs on the host and gdbserver in the guest; Windows: cdb in the guest, so dbg_command takes cdb commands (~*k, !analyze -v, sxe ld) and dbg_break module!function. Over virtio-serial ports added for the session: no network needed. Then use the other dbg_* tools (dbg_break, dbg_continue, dbg_interrupt, dbg_backtrace, dbg_registers, dbg_eval, dbg_command e.g. 'thread apply all bt', 'info sharedlibrary') as with the kernel; only the process stops, the guest runs on. Symbols are read from the guest's files (Windows: from qfa's symbol cache). dbg_detach leaves the process running (dbg_command kill ends it). Snapshots and vm_fork detach it. Works with HVF."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgUserIn) (*mcp.CallToolResult, *vmm.AttachResult, error) {
			res, err := s.mgr.DebugUser(ctx, in.VMID, vmm.UserDebugOptions{PID: in.PID, Name: in.Name, Command: in.Command, Install: in.Install})
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_detach", Description: "Detach gdb; the guest (dbg_user: the process) resumes. Breakpoints are removed."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgRef) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.DebugDetach(ctx, in.VMID); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true, Message: "detached; the target runs on"}, nil
		})

	addTool(s, &mcp.Tool{Name: "dbg_command", Description: "Run any gdb CLI command (a Windows process: cdb command) in the attached debugger and return its output. Execution commands (next, step, stepi, finish, until, continue) wait up to wait_s for the guest to stop."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgCommandIn) (*mcp.CallToolResult, *vmm.DebugResult, error) {
			res, err := s.mgr.DebugCommand(ctx, in.VMID, in.Command, time.Duration(capInt(in.WaitSecs, 10, 3600))*time.Second, capInt(in.MaxBytes, 16<<10, 256<<10))
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_break", Description: "Set a breakpoint (the target must be stopped)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgBreakIn) (*mcp.CallToolResult, *vmm.Breakpoint, error) {
			b, err := s.mgr.DebugBreak(ctx, in.VMID, in.Location, in.Hardware, in.Temporary, in.Condition)
			return nil, b, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_continue", Description: "Resume the guest and wait up to wait_s for it to stop (breakpoint hit, fault, interrupt). Meanwhile you can drive the guest with guest_exec/serial_send from another call; stops are also published as events of class 'debug'."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgContinueIn) (*mcp.CallToolResult, *vmm.DebugResult, error) {
			res, err := s.mgr.DebugContinue(ctx, in.VMID, time.Duration(capInt(in.WaitSecs, 30, 3600))*time.Second)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_interrupt", Description: "Stop the running guest, or dbg_user's process, under the debugger."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgRef) (*mcp.CallToolResult, *vmm.DebugResult, error) {
			res, err := s.mgr.DebugInterrupt(ctx, in.VMID)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_backtrace", Description: "Structured backtrace of the selected vCPU (function, file, line, address per frame).", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgBtIn) (*mcp.CallToolResult, dbgBtOut, error) {
			fr, err := s.mgr.DebugFrames(ctx, in.VMID, capInt(in.Limit, 32, 256))
			if fr == nil {
				fr = []vmm.Frame{}
			}
			return nil, dbgBtOut{Frames: fr}, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_registers", Description: "Register values (hex) of the selected vCPU.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgRegsIn) (*mcp.CallToolResult, dbgRegsOut, error) {
			r, err := s.mgr.DebugRegisters(ctx, in.VMID, in.Names)
			return nil, dbgRegsOut{Registers: r}, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_eval", Description: "Evaluate a C expression with full type information (structs, pointers, kernel globals).", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgEvalIn) (*mcp.CallToolResult, dbgEvalOut, error) {
			v, err := s.mgr.DebugEval(ctx, in.VMID, in.Expr)
			return nil, dbgEvalOut{Value: v}, err
		})

	addTool(s, &mcp.Tool{Name: "mem_read", Description: "Read guest memory (virtual or physical) through QEMU, with or without a debugger attached, even while the guest runs or after a panic. ranges reads many places in one call, e.g. the fields that a structure points to.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memReadIn) (*mcp.CallToolResult, memReadOut, error) {
			ask := in.Ranges
			if len(ask) == 0 {
				ask = []memRangeIn{{Addr: in.Addr, Len: in.Len}}
			} else if in.Addr != "" || in.Len != 0 {
				return nil, memReadOut{}, fmt.Errorf("give addr and len, or ranges")
			}
			switch in.Format {
			case "", "hexdump", "u64", "base64":
			default:
				return nil, memReadOut{}, fmt.Errorf("format must be hexdump, u64 or base64")
			}
			rs := make([]vmm.MemRange, len(ask))
			for i, r := range ask {
				rs[i] = vmm.MemRange{Addr: r.Addr, Len: r.Len, Phys: r.Phys || in.Phys && r.CR3 == ""}
				if cr3 := cmp.Or(r.CR3, in.CR3); cr3 != "" && !rs[i].Phys {
					v, err := parseHex(cr3)
					if err != nil {
						return nil, memReadOut{}, err
					}
					rs[i].CR3 = v
				}
			}
			got, err := s.mgr.ReadRanges(ctx, in.VMID, rs, in.CPU)
			if err != nil {
				return nil, memReadOut{}, err
			}
			var out memReadOut
			for i, g := range got {
				if g.Err != nil {
					if len(in.Ranges) == 0 {
						return nil, memReadOut{}, g.Err
					}
					out.Ranges = append(out.Ranges, memData{Addr: ask[i].Addr, Err: g.Err.Error()})
					continue
				}
				d := memData{Addr: fmt.Sprintf("0x%x", g.Addr), Len: len(g.Data)}
				switch in.Format {
				case "u64":
					for i := 0; i+8 <= len(g.Data); i += 8 {
						d.U64 = append(d.U64, fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(g.Data[i:])))
					}
				case "base64":
					d.B64 = base64.StdEncoding.EncodeToString(g.Data)
				default:
					d.Dump = vmm.HexDump(g.Addr, g.Data)
				}
				out.Ranges = append(out.Ranges, d)
			}
			if len(in.Ranges) == 0 {
				out = memReadOut{memData: out.Ranges[0]}
			}
			return nil, out, nil
		})
}

type linuxDumpIn struct {
	VMID         string   `json:"vm_id" jsonschema:"Linux VM id"`
	KernelBuild  string   `json:"kernel_build,omitempty" jsonschema:"kernel build whose vmlinux matches the dump (default: the build the VM booted)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"module build ids whose .ko symbols to load (mod -s in crash, -s in drgn)"`
	Commands     []string `json:"commands,omitempty" jsonschema:"crash commands, run in order in one session, e.g. 'bt', 'bt -a', 'log | tail -n 100', 'ps', 'kmem -i', 'dis -l qfa_hello_init', 'struct task_struct.comm,pid ffff...', 'sym <addr>'. Default: sys, bt, log | tail -n 60"`
	Drgn         string   `json:"drgn,omitempty" jsonschema:"a drgn script (Python; prog is the dump, helpers from drgn.helpers.linux are imported), e.g. 'for t in for_each_task(prog): print(t.pid.value_(), t.comm.string_())'"`
	New          bool     `json:"new,omitempty" jsonschema:"take a new dump even if the VM already has one (default: reuse the VM's last dump, so follow-up commands are fast)"`
	MaxBytes     int      `json:"max_bytes,omitempty" jsonschema:"cap on output (default 65536, max 524288)"`
}

func (s *Server) registerLinuxDump() {
	addTool(s, &mcp.Tool{Name: "linux_dump", Description: "Linux crash dump analysis: QEMU writes an ELF dump of the VM's memory (taken from outside the guest; works on a panicked or hung VM, no kdump needed) and qfa analyzes it on the host with crash and/or drgn against the kernel build's vmlinux. The dump is kept, so follow-up calls reuse it (pass new=true for a fresh one) while the VM is restored or keeps running. Needs a VM booted from a qfa kernel build, or kernel_symbols for a distribution's kernel; builds made by this qfa version carry VMCOREINFO in the dump (CONFIG_FW_CFG_SYSFS)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in linuxDumpIn) (*mcp.CallToolResult, *vmm.LinuxDumpResult, error) {
			var dirs, srcs []string
			for _, id := range in.ModuleBuilds {
				st, err := s.bld.Get(id)
				if err != nil {
					return nil, nil, err
				}
				if st.Kind != "module" {
					return nil, nil, fmt.Errorf("build %s is not a module build", id)
				}
				dirs = append(dirs, st.ArtifactDir)
				srcs = append(srcs, st.Src)
			}
			res, err := s.mgr.LinuxDump(ctx, in.VMID, vmm.LinuxDumpOptions{
				KernelBuild: in.KernelBuild, ModuleDirs: dirs, ModuleSrcs: srcs, Commands: in.Commands, Drgn: in.Drgn,
				New: in.New, MaxBytes: capInt(in.MaxBytes, 64<<10, 512<<10),
			})
			return nil, res, err
		})
}

type memAnalyzeIn struct {
	VMID        string   `json:"vm_id" jsonschema:"VM id (Windows or Linux)"`
	Plugins     []string `json:"plugins" jsonschema:"Volatility 3 plugins, each optionally with arguments, run in order: e.g. 'windows.pslist', 'windows.psscan', 'windows.modules', 'windows.driverscan', 'windows.driverirp', 'windows.ssdt', 'windows.callbacks', 'windows.handles --pid 4', 'windows.malfind', 'windows.netscan', 'windows.registry.printkey --key \"Software\\Microsoft\"'; 'linux.pslist', 'linux.lsmod', 'linux.check_syscall', 'linux.check_modules', 'linux.tty_check', 'linux.malfind', 'linux.sockstat'"`
	KernelBuild string   `json:"kernel_build,omitempty" jsonschema:"Linux: kernel build whose vmlinux provides the symbols (default: the build the VM booted)"`
	New         bool     `json:"new,omitempty" jsonschema:"take a new dump (default: reuse the VM's last kd_dump / linux_dump / mem_analyze dump)"`
	Renderer    string   `json:"renderer,omitempty" jsonschema:"quick (default, tab-separated), json, jsonl, csv or pretty"`
	MaxBytes    int      `json:"max_bytes,omitempty" jsonschema:"cap per plugin output (default 65536, max 524288)"`
}

func (s *Server) registerMemAnalyze() {
	addTool(s, &mcp.Tool{Name: "mem_analyze", Description: "Memory forensics with Volatility 3 over a dump of the VM's memory (the last kd_dump/linux_dump one, or a new one taken from outside the guest): processes, modules and drivers (including unlinked ones found by scanning), IRP/SSDT/callback hooks, handles, injected code, sockets, registry. Windows symbols are fetched from Microsoft's symbol server once per kernel and cached; Linux symbols are generated from the kernel build's vmlinux (dwarf2json, a minute or two the first time). The first plugin on a new dump is slower (layer scan)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memAnalyzeIn) (*mcp.CallToolResult, *vmm.VolResult, error) {
			res, err := s.mgr.Volatility(ctx, in.VMID, vmm.VolOptions{
				Plugins: in.Plugins, KernelBuild: in.KernelBuild, New: in.New, Renderer: in.Renderer,
				MaxBytes: capInt(in.MaxBytes, 64<<10, 512<<10),
			})
			return nil, res, err
		})
}

type replayIn struct {
	VMID string `json:"vm_id" jsonschema:"recording VM (vm_create record=true); its recording ends now"`
	Name string `json:"name,omitempty" jsonschema:"name of the replay VM"`
}

func (s *Server) registerReplay() {
	addTool(s, &mcp.Tool{Name: "vm_replay", Description: "End a deterministic recording (vm_create record=true) and create a VM that re-executes it instruction for instruction from where recording started, paused at the first instruction. Attach gdb (dbg_attach), set breakpoints/watchpoints and dbg_continue; dbg_command 'reverse-continue' or 'reverse-stepi' runs backwards, e.g. a watchpoint on corrupted memory then reverse-continue finds the write. The guest ignores new input; replay again any number of times from the same recording."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in replayIn) (*mcp.CallToolResult, *vmm.ReplayResult, error) {
			res, err := s.mgr.Replay(ctx, in.VMID, in.Name)
			return nil, res, err
		})
}

type covIn struct {
	VMID         string   `json:"vm_id" jsonschema:"Linux VM booted from a qfa kernel built with preset fuzz (KCOV)"`
	Command      []string `json:"command" jsonschema:"program and arguments run in the guest under KCOV, without a shell, e.g. ['/usr/sbin/insmod','/root/mydrv.ko'] or ['/root/test-ioctl','/dev/mydrv']. Only that task's kernel work is recorded (its syscalls, faults; module init for insmod), not children it forks"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"module builds whose coverage to resolve to their source lines (the module must be loaded when the command ends)"`
	KernelBuild  string   `json:"kernel_build,omitempty" jsonschema:"default: the build the VM booted"`
	Filter       string   `json:"filter,omitempty" jsonschema:"regexp on source paths to report, e.g. 'drivers/net/|fs/ext4/' (default: the modules' files when module_builds is set, else everything)"`
	MaxFuncs     int      `json:"max_funcs,omitempty" jsonschema:"functions to list (default 200)"`
	TimeoutSecs  int      `json:"timeout_s,omitempty" jsonschema:"command timeout (default 300)"`
}

func (s *Server) registerCoverage() {
	addTool(s, &mcp.Tool{Name: "cov_run", Description: "Kernel code coverage of one command (KCOV): run a program in a Linux guest and get the kernel functions it reached and, per source file, the lines covered (module files with an annotated listing, '>' = covered). Use it to see which paths of a driver a test exercises, or whether a fix is reached. Needs a kernel built with preset fuzz; module builds against it are instrumented too."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in covIn) (*mcp.CallToolResult, *vmm.CovResult, error) {
			dirs, srcs, err := s.moduleBuilds(in.ModuleBuilds)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.mgr.Coverage(ctx, in.VMID, vmm.CovOptions{
				Argv: in.Command, KernelBuild: in.KernelBuild, ModuleDirs: dirs, ModuleSrcs: srcs,
				Filter: in.Filter, MaxFuncs: in.MaxFuncs, Timeout: time.Duration(capInt(in.TimeoutSecs, 300, 3600)) * time.Second,
			})
			return nil, res, err
		})
}

func parseHex(s string) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "`", ""), "0x"), 16, 64)
	if err != nil {
		return 0, fmt.Errorf("not a hex number: %q", s)
	}
	return v, nil
}

type memTranslateIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	Addr string `json:"addr" jsonschema:"hex virtual address (kd's form with a backtick between the halves is accepted)"`
	CR3  string `json:"cr3,omitempty" jsonschema:"hex CR3 (default: vCPU cpu's current one)"`
	CPU  int    `json:"cpu,omitempty"`
}

func (s *Server) registerPageWalk() {
	addTool(s, &mcp.Tool{Name: "mem_search", Description: "Find bytes (with wildcards), text (UTF-8 and UTF-16), pointers to an address or object, or regexps in guest memory, without a dump. By default in all physical memory, read from outside the guest while it runs (or after a panic): the addresses found are physical (mem_read phys=true). With addr and len, in a virtual range; with cr3, in that address space; with pid or name, in one process, through the guest agent. For YARA rules: mem_analyze with yarascan. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memSearchIn) (*mcp.CallToolResult, *vmm.Task, error) {
			o := vmm.MemSearchOptions{PID: in.PID, Name: in.Name, Addr: in.Addr, Len: in.Len, Phys: in.Phys, CPU: in.CPU}
			o.Limit, o.Context = capInt(in.Limit, 20, 500), capInt(in.Context, 48, 512)
			for _, p := range in.Patterns {
				o.Patterns = append(o.Patterns, memscan.Pattern(p))
			}
			if in.CR3 != "" {
				var err error
				if o.CR3, err = parseHex(in.CR3); err != nil {
					return nil, nil, err
				}
			}
			t, err := s.mgr.MemSearch(ctx, in.VMID, o)
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "mem_translate", Description: "Walk the x86-64 page tables for a virtual address, from outside the guest: the physical address, page size, writable/user/NX, and each paging entry (PML4E..PTE). With cr3, in any address space: e.g. the Secure Kernel's (VTL1), whose memory NT cannot see; read it then with mem_read cr3=... or phys=true.", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memTranslateIn) (*mcp.CallToolResult, *vmm.PageWalk, error) {
			va, err := parseHex(in.Addr)
			if err != nil {
				return nil, nil, err
			}
			var cr3 uint64
			if in.CR3 != "" {
				if cr3, err = parseHex(in.CR3); err != nil {
					return nil, nil, err
				}
			}
			w, err := s.mgr.WalkPage(ctx, in.VMID, cr3, va, in.CPU)
			return nil, w, err
		})
}
