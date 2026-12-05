// Package profile holds VM profiles: named, standard setups for the kinds of
// work qfa is used for (a Linux module under KASAN, a Windows driver with a
// debugger VM attached, the Secure Kernel...). vm_create profile=NAME builds
// the whole setup, so every agent starts from the same, known state.
//
// Built-in profiles can be overridden, and new ones added, with JSON files in
// QFA_ROOT/profiles (one profile per file, named after the profile).
package profile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Debugger describes the debugger VM a Windows profile attaches with kd.
type Debugger struct {
	Image string `json:"image"`
	RAM   string `json:"ram,omitempty"`
	CPUs  int    `json:"cpus,omitempty"`
	// Transport: com (default), or net (KDNET: the target is created with
	// no_hyperv and switched with kd_configure first).
	Transport string `json:"transport,omitempty"`
}

// Bisect holds kernel_bisect defaults for bisect profiles.
type Bisect struct {
	Runs      int `json:"runs,omitempty"`
	BootWaitS int `json:"boot_timeout_s,omitempty"`
	TestWaitS int `json:"test_timeout_s,omitempty"`
}

// Profile is a standard VM setup.
type Profile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Kind: vm (default; for vm_create) or bisect (for kernel_bisect).
	Kind  string `json:"kind,omitempty"`
	OS    string `json:"os"` // linux | windows
	Image string `json:"image"`
	// KernelPreset boots the newest successful kernel build with this preset
	// (Linux); without one, vm_create asks for build_linux_kernel first.
	KernelPreset string `json:"kernel_preset,omitempty"`
	KernelAppend string `json:"kernel_append,omitempty"`
	RAM          string `json:"ram,omitempty"`
	CPUs         int    `json:"cpus,omitempty"`
	Network      string `json:"network,omitempty"`
	TTL          string `json:"ttl,omitempty"`
	NoHyperV     bool   `json:"no_hyperv,omitempty"`
	// VBS exposes VT-x and turns Virtualization-Based Security on in
	// Windows (one extra reboot).
	VBS bool `json:"vbs,omitempty"`
	// SecureKernel locates securekernel.exe after boot (needs VBS and a
	// debugger; one more reboot with boot debugging).
	SecureKernel bool `json:"secure_kernel,omitempty"`
	// SKSymbols are resolved to VTL1 addresses when SecureKernel is set.
	SKSymbols []string  `json:"sk_symbols,omitempty"`
	Debugger  *Debugger `json:"debugger,omitempty"`
	// WaitFor is the serial regex meaning "booted" (Linux); Windows
	// profiles wait for the guest agent.
	WaitFor string `json:"wait_for_serial,omitempty"`
	// Snapshot is taken once the setup is ready (convention: "clean").
	Snapshot string  `json:"snapshot,omitempty"`
	Bisect   *Bisect `json:"bisect,omitempty"`
	// Next is the playbook: what to do with the VM, step by step.
	Next []string `json:"next"`
	// Source: builtin or the file it came from.
	Source string `json:"source"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// LinuxPrompt is the root shell prompt of qfa's Linux images on the serial
// console (they log root in automatically).
const LinuxPrompt = `:~# $`

func linux(name, desc, preset, network string, next ...string) Profile {
	return Profile{Name: name, Description: desc, OS: "linux", Image: "debian12-dbg", KernelPreset: preset,
		RAM: "4G", CPUs: 2, Network: network, WaitFor: LinuxPrompt, Snapshot: "clean", Next: next}
}

var builtins = []Profile{
	linux("linux-module", "Out-of-tree Linux kernel module development under KASAN: no network, a qfa debug kernel (KASAN, DWARF, gdb scripts), snapshot 'clean'.",
		"kasan", "none",
		"build_linux_module src=<module dir> kernel=<the VM's kernel build>",
		"guest_file_push the .ko to /root, then snapshot_create name=pre-load",
		"guest_exec insmod /root/<module>.ko (and exercise it); events_wait types=[crash]",
		"on a crash: crash_report (module_builds=[<build>]); dbg_attach module_builds=[<build>] for live debugging",
		"snapshot_restore pre-load for the next attempt; vm_destroy when done"),
	linux("linux-fault", "Error-path testing of a Linux module or subsystem: a kernel with the faults preset (fault injection, KASAN), no network, snapshot 'clean'.",
		"faults", "none",
		"build_linux_module against the VM's kernel build, guest_file_push it, snapshot_create name=pre-load",
		"fault_inject kind=slab module=<module> shell='insmod /root/<module>.ko' sweep=50: fails each allocation of the load, one at a time",
		"events_wait types=[crash]; crash_report on each crash; snapshot_restore pre-load between runs",
		"trace_run to see the path a failing call takes"),
	linux("linux-net", "Network driver/protocol work: KASAN kernel, isolated network (internet only, no host/LAN), snapshot 'clean'.",
		"kasan", "isolated",
		"net_capture start before exercising the code; stop to get the pcap summary",
		"device_add a NIC (e.g. e1000e, virtio-net) to exercise probe/remove of a driver",
		"events_wait types=[crash]; crash_report; snapshot_restore clean between runs"),
	{Name: "windows-driver", OS: "windows", Image: "windows-11-dbg", RAM: "4G", CPUs: 2, Network: "none", Snapshot: "clean",
		Description: "Windows kernel driver development: test-signing target with kd (kdcom) attached from a debugger VM, snapshot 'clean' taken with kd attached.",
		Debugger:    &Debugger{Image: "windows-11-dbg", RAM: "4G", CPUs: 2, Transport: "com"},
		Next: []string{
			"build_windows_driver (C sources -> signed .sys + PDB, symbols published to kd automatically)",
			"snapshot_create name=pre-load, then win_driver_load (verifier=standard for Driver Verifier; pnp=true for PnP drivers)",
			"kd_command (bp mydrv!DriverEntry, k, !analyze -v); events_wait types=[crash] for bugchecks",
			"on a bugcheck: kd_dump for a fast post-mortem; crash_report for the signature",
			"snapshot_restore pre-load to retry (kd is dropped; kd_attach again)"}},
	{Name: "windows-kernel-debug", OS: "windows", Image: "windows-11-dbg", RAM: "4G", CPUs: 2, Network: "none", NoHyperV: true, Snapshot: "clean",
		Description: "Windows kernel debugging and analysis over KDNET (about 13x faster than kdcom for memory-heavy commands): target without Hyper-V enlightenments, kd attached over KDNET from a debugger VM.",
		Debugger:    &Debugger{Image: "windows-11-dbg", RAM: "4G", CPUs: 2, Transport: "net"},
		Next: []string{
			"kd_break, then kd_command (!process 0 0, !object, dt nt!_EPROCESS, !pte, !analyze -v...)",
			"kd_command 'g' to resume; kd_command with an empty command and wait_s waits for a breakpoint",
			"mem_analyze (Volatility 3) or kd_dump for post-mortem views of the same state",
			"snapshot_restore clean to get back to a known state (kd_attach transport=net again)"}},
	{Name: "securekernel", OS: "windows", Image: "windows-11-dbg", RAM: "6G", CPUs: 2, Network: "none", VBS: true, SecureKernel: true,
		SKSymbols: []string{"IumInvokeSecureService", "SkCallNormalMode"}, Snapshot: "clean",
		Description: "Windows Secure Kernel (VBS, VTL1) research: nested virtualization, VBS running, kd for NT/VTL0 and the boot path, securekernel.exe located and its symbols loaded, gdb hardware breakpoints for VTL1.",
		Debugger:    &Debugger{Image: "windows-11-dbg", RAM: "4G", CPUs: 2, Transport: "com"},
		Next: []string{
			"win_securekernel symbols=[...] resolves more securekernel! names (kd has the PDB loaded: x securekernel!Sk*, ln ADDR)",
			"dbg_attach (no symbols: Windows), then dbg_break location=*<addr> hardware=true (4 slots; software breakpoints do not work in VTL1), dbg_continue wait_s=...",
			"when stopped in VTL1: dbg_registers, dbg_command 'x/16gx $rsp', 'x/10i $rip'; single-stepping is unreliable: set another hardware breakpoint and continue instead",
			"dbg_detach before kd work: kd and gdb both stop the guest",
			"after any reboot the base changes (KASLR): win_securekernel again; snapshot_restore clean keeps the same boot"}},
	{Name: "bisect", Kind: "bisect", OS: "linux", Image: "debian12-dbg", KernelPreset: "kasan", RAM: "2G", CPUs: 2, WaitFor: LinuxPrompt,
		Bisect:      &Bisect{Runs: 1, BootWaitS: 180, TestWaitS: 120},
		Description: "kernel_bisect defaults: debian12-dbg guest, KASAN kernels (a memory bug shows as a crash, which counts as bad), one run per commit.",
		Next: []string{
			"kernel_bisect profile=bisect src=<tree> good=[...] bad=<rev> test='<command: exit 0 good, 125 skip>'",
			"raise runs for intermittent bugs; module_src rebuilds an out-of-tree module per step",
			"bisect_status wait_s=... until done; the result names the first bad commit"}},
}

// Store loads profiles: the built-ins plus QFA_ROOT/profiles/*.json.
type Store struct {
	Dir string
}

// List returns every profile, sorted by name. Files that fail to parse are
// reported as errors alongside the profiles that loaded.
func (s Store) List() ([]Profile, []error) {
	byName := map[string]Profile{}
	for _, p := range builtins {
		p.Source = "builtin"
		byName[p.Name] = p
	}
	var errs []error
	files, _ := filepath.Glob(filepath.Join(s.Dir, "*.json"))
	for _, f := range files {
		p, err := load(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		byName[p.Name] = p
	}
	out := make([]Profile, 0, len(byName))
	for _, p := range byName {
		if p.Next == nil {
			p.Next = []string{}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, errs
}

// Get returns the named profile.
func (s Store) Get(name string) (Profile, error) {
	all, errs := s.List()
	for _, p := range all {
		if p.Name == name {
			return p, nil
		}
	}
	names := make([]string, len(all))
	for i, p := range all {
		names[i] = p.Name
	}
	msg := fmt.Sprintf("unknown profile %q (have: %s)", name, strings.Join(names, ", "))
	if len(errs) > 0 {
		msg += fmt.Sprintf("; %d profile file(s) failed to load: %v", len(errs), errs[0])
	}
	return Profile{}, fmt.Errorf("%s", msg)
}

func load(path string) (Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, err
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return Profile{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if p.Name == "" {
		p.Name = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	p.Source = path
	if err := p.Validate(); err != nil {
		return Profile{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return p, nil
}

// Validate checks a profile's fields.
func (p Profile) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("invalid profile name %q (lowercase letters, digits, '-')", p.Name)
	}
	if p.Image == "" {
		return fmt.Errorf("profile %s: image is required", p.Name)
	}
	switch p.Kind {
	case "", "vm", "bisect":
	default:
		return fmt.Errorf("profile %s: kind must be vm or bisect", p.Name)
	}
	switch p.OS {
	case "linux", "windows":
	default:
		return fmt.Errorf("profile %s: os must be linux or windows", p.Name)
	}
	if p.OS == "windows" && p.KernelPreset != "" {
		return fmt.Errorf("profile %s: kernel_preset is for Linux", p.Name)
	}
	if p.OS == "linux" && (p.VBS || p.SecureKernel || p.Debugger != nil || p.NoHyperV) {
		return fmt.Errorf("profile %s: vbs, secure_kernel, debugger and no_hyperv are for Windows", p.Name)
	}
	if p.SecureKernel && (!p.VBS || p.Debugger == nil) {
		return fmt.Errorf("profile %s: secure_kernel needs vbs and a debugger", p.Name)
	}
	if d := p.Debugger; d != nil {
		if d.Image == "" {
			return fmt.Errorf("profile %s: debugger.image is required", p.Name)
		}
		switch d.Transport {
		case "", "com":
		case "net":
			if !p.NoHyperV {
				return fmt.Errorf("profile %s: debugger transport net needs no_hyperv", p.Name)
			}
		default:
			return fmt.Errorf("profile %s: debugger transport must be com or net", p.Name)
		}
	}
	if p.WaitFor != "" {
		if _, err := regexp.Compile(p.WaitFor); err != nil {
			return fmt.Errorf("profile %s: wait_for_serial: %w", p.Name, err)
		}
	}
	return nil
}
