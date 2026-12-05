package mcpserver

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/symcache"
	"qfa/internal/vmm"
)

type kdAttachIn struct {
	VMID         string   `json:"vm_id" jsonschema:"target Windows VM (booted with kernel debugging on COM2, as the windows-11-dbg image is)"`
	Transport    string   `json:"transport,omitempty" jsonschema:"com (default, kdcom on COM2, ~10 KB/s), net (KDNET over a bridged e1000e; target created with no_hyperv) or syndbg (KDNET over QEMU's Hyper-V synthetic debugger; target keeps its enlightenments); must match the target's kd_configure"`
	DebuggerVM   string   `json:"debugger_vm_id" jsonschema:"another running Windows VM with the Debugging Tools for Windows installed (e.g. a second windows-11-dbg VM; symbols come through qfa, no network needed); kd.exe runs there"`
	SymbolPath   string   `json:"symbol_path,omitempty" jsonschema:"kd symbol path (default 'srv*C:\\qfa\\sym*@SYMSRV@': @SYMSRV@ is qfa's persistent symbol cache, fetching from Microsoft's symbol server; driver_builds are added in front)"`
	DriverBuilds []string `json:"driver_builds,omitempty" jsonschema:"optional: build_windows_driver build ids whose PDBs are also copied to the debugger VM (C:\\qfa\\drv); not needed with the default symbol path, which serves every build's PDB"`
	BreakIn      bool     `json:"break_in,omitempty" jsonschema:"break into the target as soon as kd connects"`
	Target       string   `json:"target,omitempty" jsonschema:"kernel (default) or hypervisor: attach to the Windows hypervisor (hvix64) on the target's COM3 (after kd_configure hypervisor=on; transport com; a debugger VM of its own). Always reboots the target and breaks in while hvix64 starts (hv+0x..., ~2.5 min): set breakpoints there, then g. Limit: resuming after any later break (kd_break, a breakpoint) can hang the VM, because hvix64 times out receiving kd's large packets over the emulated UART; snapshot first"`
	AtBoot       bool     `json:"at_boot,omitempty" jsonschema:"then reboot the target with kd attached (~1 min), so the debugger is present at boot: PatchGuard stays off and software breakpoints ('bp') in kernel code are safe. Attached after boot, a 'bp' in nt or another protected image leads to bugcheck 0x109 minutes later; use hardware breakpoints ('ba e1') there"`
	WaitSecs     int      `json:"wait_s,omitempty" jsonschema:"how long to wait for kd to connect (default 60, max 600)"`
}

type kdCommandIn struct {
	VMID     string `json:"vm_id" jsonschema:"target VM id"`
	Target   string `json:"target,omitempty" jsonschema:"kernel (default) or hypervisor: the Windows hypervisor (hvix64), debugged over the target's COM3 after kd_configure hypervisor=on, with its own debugger VM"`
	Command  string `json:"command,omitempty" jsonschema:"one kd command, e.g. '!analyze -v', 'k', 'lm', 'r', '.reload', 'bp mydrv!DriverEntry', 'g', 'dt nt!_EPROCESS @$proc'; chain with ';'. Empty: only wait for/read output (e.g. after 'g', to wait for a breakpoint or bugcheck)."`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"how long to wait for the kd prompt (default 30, max 1800); commands like '.reload' or '!analyze -v' download symbols and can take minutes the first time"`
}

type kdRef struct {
	VMID     string `json:"vm_id" jsonschema:"target VM id"`
	Target   string `json:"target,omitempty" jsonschema:"kernel (default) or hypervisor: the Windows hypervisor (hvix64), debugged over the target's COM3 after kd_configure hypervisor=on, with its own debugger VM"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"how long to wait (default 15, max 120)"`
}

type kdConfigureIn struct {
	VMID       string `json:"vm_id" jsonschema:"target Windows VM"`
	Hypervisor string `json:"hypervisor,omitempty" jsonschema:"on: also let the Windows hypervisor (hvix64) be debugged, over the target's COM3 (bcdedit /hypervisorsettings serial debugport:3, hypervisordebug on); off: stop. Needs a VM where the hypervisor runs (vbs=true). Reboots"`
	Transport  string `json:"transport,omitempty" jsonschema:"com (kdcom on COM2, the image default), net (KDNET on the e1000e, needs no_hyperv) or syndbg (KDNET over hv-syndbg, needs the Hyper-V enlightenments)"`
}

type kdDumpIn struct {
	VMID         string   `json:"vm_id" jsonschema:"Windows VM to dump (running, paused, or stopped on a bugcheck); it is not modified"`
	DebuggerVM   string   `json:"debugger_vm_id" jsonschema:"another running Windows VM with the Debugging Tools (e.g. a second windows-11-dbg VM); the dump is copied there and opened with kd -z"`
	SymbolPath   string   `json:"symbol_path,omitempty" jsonschema:"kd symbol path (default: qfa's persistent symbol cache via @SYMSRV@, i.e. 'srv*C:\\qfa\\sym*@SYMSRV@')"`
	DriverBuilds []string `json:"driver_builds,omitempty" jsonschema:"optional, as in kd_attach (builds are already in the symbol cache)"`
	Command      string   `json:"command,omitempty" jsonschema:"a kd command to run once the dump is open, e.g. '!analyze -v' (saves a kd_command call)"`
	WaitSecs     int      `json:"wait_s,omitempty" jsonschema:"how long to wait for the dump to be written, copied and opened, and for the command (default 600, max 1800)"`
}

type kdDumpOut struct {
	*vmm.KDDumpResult
	CommandOutput string `json:"command_output,omitempty"`
}

func (s *Server) driverPDBs(ids []string) ([]string, error) {
	var pdbs []string
	for _, id := range ids {
		st, err := s.bld.Get(id)
		if err != nil {
			return nil, err
		}
		if st.Kind != "windriver" || st.State != "succeeded" {
			return nil, fmt.Errorf("build %s is not a successful Windows driver build", id)
		}
		pdbs = append(pdbs, st.Artifacts[st.Name+".pdb"])
	}
	return pdbs, nil
}

func (s *Server) registerKD() {
	addTool(s, &mcp.Tool{Name: "kd_dump", Description: "Windows crash dump analysis: QEMU writes a crash dump of the VM's memory (like a complete memory dump, taken from outside the guest), qfa hot-plugs it into the debugger VM as a read-only disk and kd.exe opens it there. Much faster than a live session for post-mortem work (!analyze -v, k, lm, !process, dt). Afterwards use kd_command and kd_detach; the VM itself is untouched and may keep running or be restored meanwhile. Needs VMs created by this qfa version (vmcoreinfo device, file port, qfascsi controller)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdDumpIn) (*mcp.CallToolResult, kdDumpOut, error) {
			pdbs, err := s.driverPDBs(in.DriverBuilds)
			if err != nil {
				return nil, kdDumpOut{}, err
			}
			wait := time.Duration(capInt(in.WaitSecs, 600, 1800)) * time.Second
			start := time.Now()
			res, err := s.mgr.KDDump(ctx, in.VMID, vmm.KDDumpOptions{DebuggerVM: in.DebuggerVM, SymbolPath: in.SymbolPath, SymbolFiles: pdbs, Wait: wait})
			if err != nil {
				return nil, kdDumpOut{}, err
			}
			out := kdDumpOut{KDDumpResult: res}
			if in.Command != "" && res.State == "broken" {
				left := max(wait-time.Since(start), 30*time.Second)
				cr, err := s.mgr.KDCommand(ctx, in.VMID, in.Command, left)
				if err != nil {
					return nil, out, err
				}
				out.CommandOutput = cr.Output
				out.State = cr.State
				if cr.Message != "" {
					out.Message = cr.Message
				}
			}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "kd_symbols", Description: "Show qfa's persistent symbol cache (shared by all debugger VMs, kept across VMs and restarts).", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, *symcache.Stats, error) {
			st, err := s.mgr.SymCacheStats()
			return nil, st, err
		})

	addTool(s, &mcp.Tool{Name: "kd_configure", Description: "Switch a Windows VM's kernel debug transport (bcdedit) and reboot it. KDNET ('net') is much faster than kdcom for memory-heavy commands like !analyze -v."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdConfigureIn) (*mcp.CallToolResult, okOut, error) {
			if in.Hypervisor != "" {
				if in.Transport != "" {
					return nil, okOut{}, fmt.Errorf("set transport and hypervisor in separate calls")
				}
				msg, err := s.mgr.KDConfigureHypervisor(ctx, in.VMID, in.Hypervisor == "on")
				return nil, okOut{OK: err == nil, Message: msg}, err
			}
			msg, err := s.mgr.KDConfigure(ctx, in.VMID, in.Transport)
			return nil, okOut{OK: err == nil, Message: msg}, err
		})

	addTool(s, &mcp.Tool{Name: "kd_attach", Description: "Windows kernel debugging: start kd.exe in a debugger VM and connect it to the target VM's kernel debug port (kdcom over a serial link bridged by qfa). Returns kd's banner; state is 'broken' when kd shows a prompt."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdAttachIn) (*mcp.CallToolResult, *vmm.KDResult, error) {
			pdbs, err := s.driverPDBs(in.DriverBuilds)
			if err != nil {
				return nil, nil, err
			}
			id, err := kdID(in.VMID, in.Target)
			if err != nil {
				return nil, nil, err
			}
			if id != in.VMID && in.AtBoot {
				return nil, nil, fmt.Errorf("at_boot is for the kernel session")
			}
			res, err := s.mgr.KDAttach(ctx, id, vmm.KDAttachOptions{
				SymbolFiles: pdbs,
				DebuggerVM:  in.DebuggerVM, Transport: in.Transport, SymbolPath: in.SymbolPath, BreakIn: in.BreakIn,
				Wait: time.Duration(capInt(in.WaitSecs, 60, 600)) * time.Second,
			})
			if err != nil || !in.AtBoot {
				return nil, res, err
			}
			if res.State == "broken" {
				if _, err := s.mgr.KDCommand(ctx, in.VMID, "g", 2*time.Second); err != nil {
					return nil, res, err
				}
			}
			if err := s.mgr.KDReboot(ctx, in.VMID, 10*time.Minute); err != nil {
				return nil, res, fmt.Errorf("kd attached, but the reboot failed: %w", err)
			}
			res.State = "running"
			res.Message = "rebooted with kd attached: PatchGuard is off for this boot; software breakpoints in kernel code are safe"
			return nil, res, nil
		})

	addTool(s, &mcp.Tool{Name: "kd_command", Description: "Run a kd command on a broken-in target and return its output up to the next 'kd>' prompt. 'g' resumes the target (state=running); then call with an empty command and wait_s to wait for a breakpoint or bugcheck (a bugcheck also emits a 'bugcheck' crash event)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdCommandIn) (*mcp.CallToolResult, *vmm.KDResult, error) {
			id, err := kdID(in.VMID, in.Target)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.mgr.KDCommand(ctx, id, in.Command, time.Duration(capInt(in.WaitSecs, 30, 1800))*time.Second)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "kd_break", Description: "Break into a running target (like Ctrl+Break in WinDbg)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdRef) (*mcp.CallToolResult, *vmm.KDResult, error) {
			id, err := kdID(in.VMID, in.Target)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.mgr.KDBreak(ctx, id, time.Duration(capInt(in.WaitSecs, 15, 120))*time.Second)
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "kd_detach", Description: "Resume the target if it is broken in, stop kd and drop the debug link. The target keeps debugging enabled: a later bugcheck waits for a debugger (kd_attach again)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kdRef) (*mcp.CallToolResult, okOut, error) {
			id, err := kdID(in.VMID, in.Target)
			if err != nil {
				return nil, okOut{}, err
			}
			msg, err := s.mgr.KDDetach(ctx, id)
			return nil, okOut{OK: err == nil, Message: msg}, err
		})
}

// kdID names a VM's kernel or hypervisor kd session.
func kdID(vmID, target string) (string, error) {
	switch target {
	case "", "kernel":
		return vmID, nil
	case "hypervisor":
		return vmID + vmm.HypervisorSuffix, nil
	}
	return "", fmt.Errorf("target must be kernel or hypervisor")
}
