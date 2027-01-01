package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/build"
	"qfa/internal/profile"
	"qfa/internal/vmm"
)

// profileOut is vm_create's extra output when a profile was used.
type profileOut struct {
	Name       string            `json:"name"`
	DebuggerVM string            `json:"debugger_vm_id,omitempty"`
	Kernel     string            `json:"kernel_build,omitempty"`
	Snapshot   string            `json:"snapshot,omitempty"`
	VBS        *vmm.VBSResult    `json:"vbs,omitempty"`
	SK         *vmm.SKResult     `json:"secure_kernel,omitempty"`
	Setup      []string          `json:"setup"`
	Next       []string          `json:"next"`
	KD         string            `json:"kd_banner,omitempty"`
	Durations  map[string]string `json:"durations,omitempty"`
}

func (s *Server) profiles() profile.Store {
	return profile.Store{Dir: filepath.Join(s.mgr.Root(), "profiles")}
}

// latestKernel returns the newest successful kernel build with the preset.
func latestKernel(bld *build.Builder, preset string) (string, error) {
	var best *build.Status
	for _, b := range bld.List() {
		if b.Kind != "kernel" || b.State != "succeeded" || b.Preset != preset || b.FinishedAt == nil {
			continue
		}
		if strings.Contains(b.ArtifactDir, string(filepath.Separator)+"bisect"+string(filepath.Separator)) {
			continue // a bisection step, not a tree the user works on
		}
		if best == nil || b.FinishedAt.After(*best.FinishedAt) {
			b := b
			best = &b
		}
	}
	if best == nil {
		return "", fmt.Errorf("no successful kernel build with preset %s: run build_linux_kernel src=<tree> preset=%s (build_status wait_s=...), then vm_create again, or pass kernel=<build id>", preset, preset)
	}
	return best.ID, nil
}

// applyProfile fills createIn's unset fields from the profile.
func applyProfile(in *createIn, p profile.Profile) {
	set := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	set(&in.Image, p.Image)
	set(&in.Name, p.Name)
	set(&in.RAM, p.RAM)
	set(&in.Network, p.Network)
	set(&in.Append, p.KernelAppend)
	set(&in.TTL, p.TTL)
	set(&in.WaitFor, p.WaitFor)
	if in.CPUs == 0 {
		in.CPUs = p.CPUs
	}
	in.NoHyperV = in.NoHyperV || p.NoHyperV
	in.VBS = in.VBS || p.VBS
}

// createProfile builds a profile's whole setup. On failure the VMs it
// created are destroyed and the error lists the steps that ran.
func (s *Server) createProfile(ctx context.Context, t *vmm.TaskRun, in createIn) (createOut, error) {
	p, err := s.profiles().Get(in.Profile)
	if err != nil {
		return createOut{}, err
	}
	if p.Kind == "bisect" {
		return createOut{}, fmt.Errorf("profile %s is for kernel_bisect (kernel_bisect profile=%s)", p.Name, p.Name)
	}
	applyProfile(&in, p)
	po := &profileOut{Name: p.Name, Snapshot: p.Snapshot, Next: p.Next, Durations: map[string]string{}}
	step := func(format string, a ...any) {
		po.Setup = append(po.Setup, fmt.Sprintf(format, a...))
		t.Logf(format, a...)
	}
	timed := func(name string, t0 time.Time) { po.Durations[name] = time.Since(t0).Round(time.Second).String() }
	if p.KernelPreset != "" && in.Kernel == "" {
		if in.Kernel, err = latestKernel(s.bld, p.KernelPreset); err != nil {
			return createOut{}, fmt.Errorf("profile %s: %w", p.Name, err)
		}
		step("kernel: newest %s build %s", p.KernelPreset, in.Kernel)
	}
	po.Kernel = in.Kernel
	ttl, err := parseTTL(in.TTL)
	if err != nil {
		return createOut{}, err
	}
	var created []string
	fail := func(err error) (createOut, error) {
		for _, id := range created {
			s.mgr.Destroy(context.WithoutCancel(ctx), id)
		}
		msg := fmt.Sprintf("profile %s failed: %v", p.Name, err)
		if len(po.Setup) > 0 {
			msg += " (after: " + strings.Join(po.Setup, "; ") + ")"
		}
		if len(created) > 0 {
			msg += "; destroyed VMs " + strings.Join(created, ", ")
		}
		return createOut{}, errors.New(msg)
	}

	// The debugger VM boots in parallel with the target.
	var dbgVM *vmm.VM
	var dbgErr error
	var wg sync.WaitGroup
	t0 := time.Now()
	if d := p.Debugger; d != nil {
		dbg, err := s.mgr.Create(ctx, vmm.CreateOptions{TTL: ttl, Pinned: in.Pinned, Image: d.Image, Name: in.Name + "-debugger",
			RAM: d.RAM, CPUs: d.CPUs, Network: "none", Profile: p.Name + ":debugger"})
		if err != nil {
			return fail(fmt.Errorf("debugger VM: %w", err))
		}
		created = append(created, dbg.ID)
		dbgVM = dbg
		po.DebuggerVM = dbg.ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			dbgErr = waitWindows(ctx, dbg, 15*time.Minute)
		}()
	}
	vm, err := s.mgr.Create(ctx, vmm.CreateOptions{TTL: ttl, Pinned: in.Pinned, Image: in.Image, Name: in.Name, RAM: in.RAM,
		CPUs: in.CPUs, Network: in.Network, DiskGiB: in.DiskGiB, Kernel: in.Kernel, KernelAppend: in.Append,
		NoHyperV: in.NoHyperV, VBS: in.VBS, Stealth: in.Stealth, CPU: in.CPU, QemuBuild: in.QemuBuild, HotplugPorts: in.HotplugPorts, Profile: p.Name})
	if err != nil {
		wg.Wait()
		return fail(err)
	}
	created = append([]string{vm.ID}, created...)
	t.SetVM(vm.ID)
	step("created VM %s (%s)", vm.ID, in.Image)
	if dbgVM != nil {
		step("created debugger VM %s (%s)", dbgVM.ID, dbgVM.Image)
	}
	meta := vm.Meta
	out := createOut{VM: &meta, Profile: po}

	if vm.OS == "windows" {
		if err := waitWindows(ctx, vm, 15*time.Minute); err != nil {
			wg.Wait()
			return fail(err)
		}
	} else if in.WaitFor != "" {
		var lo lifecycleOut
		if err := waitBoot(ctx, vm, 0, bootWait{WaitFor: in.WaitFor, WaitSecs: capInt(in.WaitSecs, 300, 1800)}, &lo); err != nil {
			return fail(err)
		}
		out.SerialSeen = lo.SerialSeen
		if lo.WaitTimeout {
			return fail(fmt.Errorf("no %q on the serial console in time; last output: %s", in.WaitFor, tail(lo.SerialSeen, 600)))
		}
	}
	timed("boot", t0)
	step("booted")

	if p.VBS {
		t := time.Now()
		r, err := s.mgr.WinVBS(ctx, vm.ID, vmm.WinVBSOptions{Action: "enable"})
		if err != nil {
			wg.Wait()
			return fail(fmt.Errorf("enable VBS: %w", err))
		}
		po.VBS = r
		timed("vbs", t)
		if r.Status != 2 {
			wg.Wait()
			return fail(fmt.Errorf("VBS is not running: %s", r.Message))
		}
		step("VBS running")
	}

	if d := p.Debugger; d != nil {
		wg.Wait()
		if dbgErr != nil {
			return fail(fmt.Errorf("debugger VM: %w", dbgErr))
		}
		transport := d.Transport
		if transport == "" {
			transport = "com"
		}
		if transport != "com" {
			t := time.Now()
			after := vm.Events.Last()
			if _, err := s.mgr.KDConfigure(ctx, vm.ID, transport); err != nil {
				return fail(fmt.Errorf("kd_configure %s: %w", transport, err))
			}
			// KDConfigure starts the reboot; wait for it to finish.
			rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			reset := vm.Events.Wait(rctx, after, []string{"reset"})
			cancel()
			if reset == nil {
				return fail(errors.New("kd_configure: the VM did not reboot within 5 minutes"))
			}
			if err := waitWindows(ctx, vm, 15*time.Minute); err != nil {
				return fail(err)
			}
			timed("kd_configure", t)
			step("kd transport %s configured (rebooted)", transport)
		}
		t := time.Now()
		r, err := s.mgr.KDAttach(ctx, vm.ID, vmm.KDAttachOptions{DebuggerVM: dbgVM.ID, Transport: transport, Wait: 5 * time.Minute})
		if err != nil {
			return fail(fmt.Errorf("kd_attach: %w", err))
		}
		if r.State == "broken" {
			if _, err := s.mgr.KDCommand(ctx, vm.ID, "g", 5*time.Second); err != nil {
				return fail(err)
			}
		}
		po.KD = tail(r.Output, 1500)
		timed("kd_attach", t)
		step("kd attached over %s from %s; target running", transport, dbgVM.ID)
		// With kd present at boot PatchGuard stays off, so 'bp' in kernel
		// code is safe. win_securekernel reboots with kd attached anyway.
		if !p.SecureKernel {
			t := time.Now()
			if err := s.mgr.KDReboot(ctx, vm.ID, 10*time.Minute); err != nil {
				return fail(fmt.Errorf("reboot with kd attached: %w", err))
			}
			timed("kd_boot", t)
			step("rebooted with kd attached (PatchGuard off: software breakpoints are safe)")
		}
	}

	if p.SecureKernel {
		t := time.Now()
		r, err := s.mgr.WinSecureKernel(ctx, vm.ID, vmm.SKOptions{Symbols: p.SKSymbols})
		if err != nil {
			return fail(fmt.Errorf("locate the Secure Kernel: %w", err))
		}
		po.SK = r
		timed("secure_kernel", t)
		step("securekernel.exe at %s, symbols loaded in kd", r.Base)
	}

	if p.Snapshot != "" {
		t := time.Now()
		if _, err := s.mgr.SaveSnapshot(ctx, vm.ID, p.Snapshot, true); err != nil {
			return fail(fmt.Errorf("snapshot %s: %w", p.Snapshot, err))
		}
		timed("snapshot", t)
		step("snapshot %q saved", p.Snapshot)
	}
	if m, err := s.mgr.Get(vm.ID); err == nil {
		meta = m.Meta
	}
	return out, nil
}

// waitWindows waits until a Windows guest's agent answers, then a little
// longer for the services to come up.
func waitWindows(ctx context.Context, vm *vmm.VM, timeout time.Duration) error {
	var lo lifecycleOut
	if err := waitBoot(ctx, vm, 0, bootWait{WaitAgent: true, WaitSecs: int(timeout / time.Second)}, &lo); err != nil {
		return err
	}
	if lo.WaitTimeout {
		return fmt.Errorf("VM %s: the guest agent did not answer within %s", vm.ID, timeout)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Second):
	}
	return nil
}

type profilesIn struct {
	Name string `json:"name,omitempty" jsonschema:"one profile; omit to list all"`
}

type profilesOut struct {
	Profiles []profile.Profile `json:"profiles"`
	Errors   []string          `json:"errors,omitempty"`
	Dir      string            `json:"custom_dir"`
}

type winVBSIn struct {
	VMID   string `json:"vm_id" jsonschema:"Windows VM id"`
	Action string `json:"action,omitempty" jsonschema:"status (default), enable or disable; enable/disable reboot the VM (kd must be detached)"`
	HVCI   bool   `json:"hvci,omitempty" jsonschema:"enable: also turn on memory integrity (HVCI); unsigned/test-signed drivers may then fail to load"`
	Wait   *int   `json:"wait,omitempty" jsonschema:"how long this call lasts at most (default 45, 0: do not wait, max 1800; many clients give up after 60 s); then it returns a task to follow with task_info, whose result is this call's, and the work goes on"`
}

// winVBSOut is the result or, while there is none, the task.
type winVBSOut struct {
	*vmm.VBSResult
	Task *vmm.Task `json:"task,omitempty"`
}

// winVBSSchema is winVBSOut's schema without the result's fields being
// required: an answer with the task has none of them.
func winVBSSchema() *jsonschema.Schema {
	sc, err := jsonschema.For[winVBSOut](nil)
	if err != nil {
		panic(err) // as mcp.AddTool does for the types it infers from
	}
	sc.Required = nil
	return sc
}

type winSKIn struct {
	VMID    string   `json:"vm_id" jsonschema:"Windows VM id (VBS running)"`
	Symbols []string `json:"symbols,omitempty" jsonschema:"securekernel names to resolve, e.g. IumInvokeSecureService, SkCallNormalMode; wildcards list matches (Skmm*)"`
	Reboot  bool     `json:"reboot,omitempty" jsonschema:"with kd attached: reboot and read the base from winload's report, instead of looking in memory"`
	WaitS   int      `json:"wait_s,omitempty" jsonschema:"timeout for the reboot (default 600, max 1800)"`
}

type winSKTraceIn struct {
	VMID    string `json:"vm_id" jsonschema:"Windows VM id (VBS running, gdb not attached)"`
	Seconds int    `json:"seconds,omitempty" jsonschema:"how long to trace (default 30, max 600); with shell, its timeout"`
	MaxHits int    `json:"max_hits,omitempty" jsonschema:"stop counting after this many calls (default 5000, max 100000)"`
	Shell   string `json:"shell,omitempty" jsonschema:"cmd.exe command run in the guest while tracing (the trace ends with it), to see which secure calls an action makes"`
}

func (s *Server) registerProfiles() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	addTool(s, &mcp.Tool{Name: "vm_profiles", Description: "List the VM profiles: standard setups that vm_create profile=NAME builds in one call (image, kernel preset, network, debugger VM with kd, VBS, snapshot 'clean'), each with a playbook of next steps. Start here to pick the setup for a task. Custom profiles: JSON files in custom_dir.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in profilesIn) (*mcp.CallToolResult, profilesOut, error) {
			st := s.profiles()
			out := profilesOut{Dir: st.Dir}
			if in.Name != "" {
				p, err := st.Get(in.Name)
				if err != nil {
					return nil, out, err
				}
				out.Profiles = []profile.Profile{p}
				return nil, out, nil
			}
			all, errs := st.List()
			out.Profiles = all
			for _, e := range errs {
				out.Errors = append(out.Errors, e.Error())
			}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "win_vbs", OutputSchema: winVBSSchema(), Description: "Virtualization-Based Security in a Windows VM: status (Win32_DeviceGuard: vbs off / configured / running, hypervisor, services such as HVCI), enable or disable (registry + hypervisorlaunchtype, then a reboot, ~2-3 min; disable turns the Windows hypervisor off too). enable needs a VM created with vbs=true (VT-x exposed). What takes longer than wait (45 s), as enable and disable do, goes on as the task returned. Profile securekernel does all of this."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winVBSIn) (*mcp.CallToolResult, winVBSOut, error) {
			start := time.Now()
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, winVBSOut{}, err
			}
			action := in.Action
			if action == "" {
				action = "status"
			}
			r, t, err := orTask(ctx, s, start, in.Wait, "win_vbs", vm.ID, "VBS "+action+" on "+vmLabel(vm), func(ctx context.Context, _ *vmm.TaskRun) (*vmm.VBSResult, error) {
				return s.mgr.WinVBS(ctx, in.VMID, vmm.WinVBSOptions{Action: in.Action, HVCI: in.HVCI})
			})
			return nil, winVBSOut{VBSResult: r, Task: t}, err
		})

	addTool(s, &mcp.Tool{Name: "win_sk_trace", Description: "Trace the secure calls (VTL0 -> VTL1) Windows makes: counts per secure service call number (SSCN), with the NT functions that made them (e.g. nt!VslCreateSecureSection+0x5c), over a time window or while a guest command runs. A dbg_trace of nt!VslpEnterIumSecureMode: a hardware breakpoint that logs and goes on, with names from the PDBs; kd is not needed, but may be attached with the guest running. The artifact has every call in order. SSCNs change between Windows builds: this maps them on the guest's own build. Use it to find the secure service an action reaches before setting VTL1 breakpoints (win_securekernel, dbg_break hardware=true)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winSKTraceIn) (*mcp.CallToolResult, *vmm.SKTraceResult, error) {
			r, err := s.mgr.WinSKTrace(ctx, in.VMID, vmm.SKTraceOptions{Duration: time.Duration(capInt(in.Seconds, 30, 600)) * time.Second,
				MaxHits: capInt(in.MaxHits, 5000, 100000), Shell: in.Shell})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "win_securekernel", Description: "Locate the Windows Secure Kernel (securekernel.exe, VTL1) in a VBS VM: its base in this boot and VTL1's CR3 (for mem_read, mem_search and mem_translate cr3=...), found in the guest's physical memory (under a minute), without kd, a reboot or the guest agent, and the given names resolved to addresses with its PDB. With kd attached the symbols are loaded there too (kd breaks in for it). NT's debugger cannot stop in VTL1: break there with dbg_attach symbols=[{\"module\":\"securekernel\"}] + dbg_break location=securekernel!function (hardware, max 4; single-stepping is unreliable). Addresses change at every boot (KASLR), not across snapshot_restore."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winSKIn) (*mcp.CallToolResult, *vmm.SKResult, error) {
			r, err := s.mgr.WinSecureKernel(ctx, in.VMID, vmm.SKOptions{Symbols: in.Symbols, Reboot: in.Reboot,
				Wait: time.Duration(capInt(in.WaitS, 600, 1800)) * time.Second})
			return nil, r, err
		})
}
