package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/profile"
)

// guideURI is the MCP resource with qfa's conventions and profiles.
const guideURI = "qfa://guide"

// conventions is how every agent should set up and name things, so that
// sessions look alike to the humans reading them (web UI, timelines).
const conventions = `# qfa guide

## Start from a profile
Pick the profile that matches the task (vm_profiles) and create the setup in one call:
vm_create profile=<name> name=<task-name>. The profile chooses the image, the kernel, the
network, the debugger VM and its link, and takes the "clean" snapshot; the result's
profile.next is the playbook. Override single fields only when the task needs it (e.g. ram).
Without a matching profile, use vm_create with explicit fields and follow the same conventions.

## Conventions
- Names: name VMs after the task, short and lowercase (e.g. "ext4-uaf", "mydrv-ioctl");
  a profile's debugger VM is "<name>-debugger".
- Snapshots: "clean" = setup ready, nothing of yours loaded (profiles take it);
  "pre-load" = right before loading your code. Restore "pre-load" between attempts,
  "clean" to start over. Other snapshot names: what they hold ("after-mount").
- Network: "none" unless the task needs it; "isolated" for downloads (internet only, no host
  or LAN); "nat" only when the guest must reach the host's network.
- Lifetime: VMs expire (default ttl in system_status); vm_ttl extends; pin only for VMs a
  human keeps using. Destroy your VMs when done; gc frees old builds.
- Kernels: build_linux_kernel with the preset the profile names (kasan for memory bugs,
  faults for error paths, fuzz for coverage, lockdep for locking); profiles boot the newest
  successful build with that preset.
- Crashes: events_wait types=[crash], then crash_report; the signature identifies the bug.

## What connects to what
- Linux: gdb attaches to the VM's own gdbstub (dbg_attach); no second VM.
- Windows: kd.exe runs in a debugger VM (a second windows-11-dbg) linked to the target's
  debug port: kdcom over COM2 by default, KDNET (transport net, target with no_hyperv) for
  speed. One debugger VM per target.
- Secure Kernel (VTL1): kd covers NT, the boot path and finds securekernel.exe; VTL1 itself
  is debugged through QEMU's gdbstub with hardware breakpoints (dbg_attach + dbg_break
  hardware=true) at the addresses win_securekernel resolves. Detach one debugger before
  using the other when they would both stop the guest.

## Windows debugging pitfalls
- PatchGuard: a software breakpoint ('bp') in nt or another protected image, set by a kd
  that was not attached at boot, leads to bugcheck 0x109 minutes later. Profiles reboot the
  target with kd attached (PatchGuard off); kd_attach at_boot=true does the same. Otherwise
  use hardware breakpoints ('ba e1 ADDR'). crash_report decodes every bugcheck parameter
  (bugcheck.args) from the debugger's own documentation (!analyze -show).
- Hypervisor (hvix64): kd_configure hypervisor=on, then kd_attach target=hypervisor with a
  second debugger VM; it reboots the target and breaks in while the hypervisor starts, then
  kd_break/kd_command/g work while Windows runs. No public symbols for hv. transport=net
  (both calls) is faster but needs a VM created with vbs=true no_hyperv=true.
- VTL1: kd cannot read or break there. win_sk_trace maps secure call numbers (SSCNs, which
  change between builds) to the NT functions that make them; win_securekernel resolves
  securekernel! symbols; mem_translate/mem_read with VTL1's CR3 (dbg_registers at a VTL1
  breakpoint) read its memory after the guest went back to VTL0. snapshot_create while gdb
  holds the guest at a VTL1 breakpoint saves that stop; snapshot_restore brings it back paused
  there (dbg_attach, change the input, dbg_continue): replay one secure call many times.

## Malware and anti-VM checks
- vm_create image=windows-11-stealth: a VM with no virtio device or software (agent on COM1),
  always stealth (guest_file_write over COM1 runs ~30 KB/s). Or stealth=true on any image: no hypervisor CPUID, a real CPU (cpu=<vm_cpu_profiles
  name>, default a desktop part at the host's clock) and a real OEM machine of its era in SMBIOS,
  ACPI (with a thermal zone), chipset and graphics ids, firmware (qfa's OVMF: no EDK II boot
  entries or logo; the OEM's and Microsoft's Secure Boot keys, enforced on Windows unless
  secure_boot=false, which kd_configure needs; fw_cfg's ports off once the OS runs), no
  option ROMs, an ME (HECI), EHCI with Intel's hubs, the workstations' TPM 2.0 (Nuvoton, Infineon), the disk's SMART
  history and SATA identity, the board's memory map (MMCONFIG, RAM below 4 GB) and DIMM slots, the OEM's keyboard, AMI's ACPI names and
  legacy devices, KVM's MSRs fault, the part's power and thermal MSRs, microcode and ACPI P-states
  (the OS scales the clock), invariant TSC, HD Audio, disk, NICs, USB and
  monitor. What stays: VM-exit timing (CPUID ~2300 cycles), QEMU's
  VGA under its ids; with other images
  their virtio-serial agent and drivers. No guest_panicked event; kd_configure turns debugging on.

## Further reading (VBS, Secure Kernel)
- A. Ionescu, "Battle of the SKM and IUM" (Black Hat 2015): VSM, SKM and IUM design.
- S. Amar, "VBS and VSM Internals" (BlueHat IL 2018); S. Amar & D. King, "Breaking VSM by
  Attacking SecureKernel" (Black Hat 2020): the secure call interface and its bugs.
- ERNW, "Virtual Secure Mode: architecture, initialization, communication interfaces";
  BSI, "Work Package 6: Virtual Secure Mode": independent analyses of VTL calls and SSCNs.
- J. Jagt, "Analysis of Windows Secure Kernel security bugs" (Radboud MSc, 2025): the
  QEMU/KVM setup qfa automates, and snapshot-based fuzzing of IumInvokeSecureService.
`

// renderGuide returns the guide with the current profiles.
func renderGuide(ps []profile.Profile, errs []error) string {
	var b strings.Builder
	b.WriteString(conventions)
	b.WriteString("\n## Profiles\n")
	for _, p := range ps {
		use := "vm_create profile=" + p.Name
		if p.Kind == "bisect" {
			use = "kernel_bisect profile=" + p.Name
		}
		fmt.Fprintf(&b, "\n### %s\n%s\nUse: %s. Image %s", p.Name, p.Description, use, p.Image)
		if p.KernelPreset != "" {
			fmt.Fprintf(&b, ", kernel preset %s", p.KernelPreset)
		}
		if p.Network != "" {
			fmt.Fprintf(&b, ", network %s", p.Network)
		}
		if p.Debugger != nil {
			t := p.Debugger.Transport
			if t == "" {
				t = "com"
			}
			fmt.Fprintf(&b, ", debugger VM %s over %s", p.Debugger.Image, t)
		}
		if p.VBS {
			b.WriteString(", VBS on")
		}
		if p.Snapshot != "" {
			fmt.Fprintf(&b, ", snapshot %q", p.Snapshot)
		}
		b.WriteString(".\n")
		for i, n := range p.Next {
			fmt.Fprintf(&b, "%d. %s\n", i+1, n)
		}
	}
	for _, e := range errs {
		fmt.Fprintf(&b, "\n(profile file not loaded: %v)\n", e)
	}
	return b.String()
}

// playbook is the prompt text for a task with a profile.
func playbook(p profile.Profile, task string) string {
	var b strings.Builder
	if task != "" {
		fmt.Fprintf(&b, "Task: %s\n\n", task)
	}
	if p.Kind == "bisect" {
		fmt.Fprintf(&b, "Use qfa's %s profile: %s\n\n", p.Name, p.Description)
	} else {
		fmt.Fprintf(&b, "Use qfa's %s profile: %s\n\nSet it up with vm_create profile=%s name=<short task name>; it returns when the setup is ready (VM ids in vm and profile.debugger_vm_id).\n\n", p.Name, p.Description, p.Name)
	}
	b.WriteString("Then:\n")
	for i, n := range p.Next {
		fmt.Fprintf(&b, "%d. %s\n", i+1, n)
	}
	b.WriteString("\nConventions: snapshot \"pre-load\" before loading your code and restore it between attempts; wait for crashes with events_wait types=[crash] and decode them with crash_report; destroy the VMs when done. The full guide is the resource " + guideURI + ".")
	return b.String()
}

func (s *Server) registerGuide() {
	s.srv.AddResource(&mcp.Resource{URI: guideURI, Name: "guide", Title: "qfa guide: profiles and conventions", MIMEType: "text/markdown",
		Description: "How to set up VMs with qfa: the profiles, naming and snapshot conventions, and which debugger connects to what."},
		func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			ps, errs := s.profiles().List()
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: guideURI, MIMEType: "text/markdown", Text: renderGuide(ps, errs)}}}, nil
		})
	// One prompt per profile known at startup; the text is read when the
	// prompt is used, so edits to a profile file show up without a restart.
	ps, _ := s.profiles().List()
	for _, p := range ps {
		name := p.Name
		s.srv.AddPrompt(&mcp.Prompt{Name: name, Title: "qfa: " + name, Description: p.Description,
			Arguments: []*mcp.PromptArgument{{Name: "task", Description: "what to investigate or develop"}}},
			func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
				p, err := s.profiles().Get(name)
				if err != nil {
					return nil, err
				}
				return &mcp.GetPromptResult{Description: p.Description, Messages: []*mcp.PromptMessage{{Role: "user",
					Content: &mcp.TextContent{Text: playbook(p, req.Params.Arguments["task"])}}}}, nil
			})
	}
}
