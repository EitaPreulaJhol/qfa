package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

type dbgAttachIn struct {
	VMID         string   `json:"vm_id" jsonschema:"VM id"`
	KernelBuild  string   `json:"kernel_build,omitempty" jsonschema:"kernel build whose vmlinux to load (default: the build the VM booted; distro kernels get no symbols)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"module build ids whose .ko symbols lx-symbols should load (also for modules loaded later)"`
}

type dbgRef struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
}

type dbgCommandIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Command  string `json:"command" jsonschema:"gdb CLI command, e.g. 'bt full', 'info registers rip', 'x/16gx $rsp', 'p *current', 'lx-dmesg', 'lx-ps', 'lx-lsmod', 'next', 'finish'"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"if the command resumes the guest (next, step, finish, continue...), wait this long for it to stop (default 10, max 600)"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"cap on output (default 16384, max 262144)"`
}

type dbgBreakIn struct {
	VMID      string `json:"vm_id" jsonschema:"VM id"`
	Location  string `json:"location" jsonschema:"function, file:line or *address; unknown locations stay pending (e.g. functions of modules not loaded yet)"`
	Hardware  bool   `json:"hardware,omitempty" jsonschema:"use a hardware breakpoint (limited to 4)"`
	Temporary bool   `json:"temporary,omitempty" jsonschema:"delete after the first hit"`
	Condition string `json:"condition,omitempty" jsonschema:"C condition, e.g. 'pid == 1'"`
}

type dbgContinueIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"how long to wait for a stop (breakpoint, fault...) before returning with state=running (default 30, max 1800)"`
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

type memReadIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	Addr   string `json:"addr" jsonschema:"hex address, or kernel symbol[+offset] (resolved with the VM kernel build's System.map)"`
	Len    int    `json:"len" jsonschema:"bytes to read (max 1048576)"`
	Phys   bool   `json:"phys,omitempty" jsonschema:"treat addr as a guest physical address"`
	CPU    int    `json:"cpu,omitempty" jsonschema:"vCPU whose page tables translate virtual addresses (default 0)"`
	Format string `json:"format,omitempty" jsonschema:"hexdump (default), u64 (little-endian words) or base64"`
}

type memReadOut struct {
	Addr string   `json:"addr"`
	Len  int      `json:"len"`
	Dump string   `json:"hexdump,omitempty"`
	U64  []string `json:"u64,omitempty"`
	B64  string   `json:"base64,omitempty"`
}

func (s *Server) registerDebug() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}

	addTool(s, &mcp.Tool{Name: "dbg_attach", Description: "Attach gdb to the VM's gdbstub (the guest halts until dbg_continue or dbg_detach). Loads vmlinux and the Linux gdb scripts (lx-dmesg, lx-ps, lx-lsmod, lx-symbols...) from the kernel build. Works on a panicked VM too, to inspect the crash state."},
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
			res, err := s.mgr.DebugAttach(ctx, in.VMID, vmm.AttachOptions{KernelBuild: in.KernelBuild, ModuleDirs: dirs})
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_detach", Description: "Detach gdb; the guest resumes. Breakpoints are removed."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgRef) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.DebugDetach(ctx, in.VMID); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true, Message: "detached; guest running"}, nil
		})

	addTool(s, &mcp.Tool{Name: "dbg_command", Description: "Run any gdb CLI command in the attached debugger and return its output. Execution commands (next, step, stepi, finish, until, continue) wait up to wait_s for the guest to stop."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgCommandIn) (*mcp.CallToolResult, *vmm.DebugResult, error) {
			res, err := s.mgr.DebugCommand(ctx, in.VMID, in.Command, time.Duration(capInt(in.WaitSecs, 10, 600))*time.Second, capInt(in.MaxBytes, 16<<10, 256<<10))
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_break", Description: "Set a breakpoint (the guest must be stopped)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgBreakIn) (*mcp.CallToolResult, *vmm.Breakpoint, error) {
			b, err := s.mgr.DebugBreak(ctx, in.VMID, in.Location, in.Hardware, in.Temporary, in.Condition)
			return nil, b, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_continue", Description: "Resume the guest and wait up to wait_s for it to stop (breakpoint hit, fault, interrupt). Meanwhile you can drive the guest with guest_exec/serial_send from another call; stops are also published as events of class 'debug'."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgContinueIn) (*mcp.CallToolResult, *vmm.DebugResult, error) {
			res, err := s.mgr.DebugContinue(ctx, in.VMID, time.Duration(capInt(in.WaitSecs, 30, 1800))*time.Second)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "dbg_interrupt", Description: "Stop a running guest under the debugger."},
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

	addTool(s, &mcp.Tool{Name: "mem_read", Description: "Read guest memory (virtual or physical) through QEMU, with or without a debugger attached, even while the guest runs or after a panic.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memReadIn) (*mcp.CallToolResult, memReadOut, error) {
			addr, b, err := s.mgr.ReadMemory(ctx, in.VMID, in.Addr, in.Len, in.Phys, in.CPU)
			if err != nil {
				return nil, memReadOut{}, err
			}
			out := memReadOut{Addr: fmt.Sprintf("0x%x", addr), Len: len(b)}
			switch in.Format {
			case "", "hexdump":
				out.Dump = vmm.HexDump(addr, b)
			case "u64":
				for i := 0; i+8 <= len(b); i += 8 {
					out.U64 = append(out.U64, fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(b[i:])))
				}
			case "base64":
				out.B64 = base64.StdEncoding.EncodeToString(b)
			default:
				return nil, memReadOut{}, fmt.Errorf("format must be hexdump, u64 or base64")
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
	addTool(s, &mcp.Tool{Name: "linux_dump", Description: "Linux crash dump analysis: QEMU writes an ELF dump of the VM's memory (taken from outside the guest; works on a panicked or hung VM, no kdump needed) and qfa analyzes it on the host with crash and/or drgn against the kernel build's vmlinux. The dump is kept, so follow-up calls reuse it (pass new=true for a fresh one) while the VM is restored or keeps running. Needs a VM booted from a qfa kernel build; builds made by this qfa version carry VMCOREINFO in the dump (CONFIG_FW_CFG_SYSFS)."},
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
