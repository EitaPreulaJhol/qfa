// Package mcpserver exposes qfa to agents as MCP tools.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/activity"
	"qfa/internal/audit"
	"qfa/internal/auth"
	"qfa/internal/bisect"
	"qfa/internal/build"
	"qfa/internal/events"
	"qfa/internal/gc"
	"qfa/internal/serial"
	"qfa/internal/timeline"
	"qfa/internal/vmm"
)

// Version is reported to MCP clients.
var Version = "0.1.0-dev"

const instructions = `qfa (QEMU for Agents) runs disposable QEMU virtual machines (KVM on Linux hosts, HVF on macOS)
for low-level Linux and Windows kernel and driver work, and for everyday Linux machines.

For a plain Linux machine (a server, a place to try or build something), call vm_quick_create
os=<os_catalog id> name=<task>: it downloads the system if needed, creates the VM, waits for its
first boot and returns how to use it (guest_exec, SSH). People create VMs the same way in the
web UI; they may hand you one by its id. system_status host_runtime says what this host supports.

For kernel and driver work, start with a profile: vm_profiles lists standard setups (linux-module, linux-fault, linux-net,
windows-driver, windows-kernel-debug, securekernel; bisect for kernel_bisect), and
vm_create profile=<name> name=<task> builds one in a single call (kernel, network, debugger VM
with kd attached, VBS, snapshot "clean") and returns its playbook (profile.next). The resource
qfa://guide has the conventions (names, snapshots, networks) and what connects to what; the
prompts named after the profiles give the playbook for a task.

Typical loop:
 1. vm_list_images, then vm_create (network "none" by default: no network; "isolated" gives
    internet access only). VMs expire (ttl; vm_ttl extends or pins them), and qfa enforces
    RAM/vCPU/VM/disk limits: on "quota exceeded", system_status shows what is in use; stop or
    destroy VMs you no longer need, and gc frees disk from old builds.
 2. Wait for boot with serial_send (expect a login prompt) or events_wait.
 3. snapshot_create "clean" once the guest is ready, and again right before loading
    untrusted/experimental code ("pre-load").
 4. Load and exercise the driver/module (guest_exec if the guest agent is up, otherwise serial_send).
 5. events_wait with types ["crash"] to catch panics, oopses, KASAN reports and bugchecks.
    On a crash the VM is paused (panic=pause) so its state can be inspected.
    crash_report decodes it: title, stable signature (same signature = same bug), culprit
    with source lines, stack resolved to file:line.
 6. snapshot_restore "pre-load" to try the next hypothesis in seconds, without rebooting.
 7. vm_destroy when done.
 A hung or wedged guest: vm_reset (hard reset button) or vm_reboot (orderly, through the guest
 agent); vm_stop powers a VM off keeping its disk (force=true kills it), vm_start boots it again.
 vm_fork clones a VM's current state into up to 8 VMs continuing from the same instant: try
 several hypotheses in parallel instead of restoring in series.
 fault_inject fails allocations/copies/functions to exercise error paths (sweep: every call
 one at a time); trace_run traces one command with ftrace and summarizes it, win_trace one in
 Windows with ETW (files, registry, system calls, pool, a driver's own events),
 bpf_run runs a bpftrace program in a Linux guest and returns its maps as data; win_verifier
 drives Driver Verifier (including low resources simulation).
 mem_diff shows what a command (or the time between snapshots) changed in guest memory.
 net_capture records a VM's traffic (pcap) from outside the guest and summarizes it.
 vm_network lists a VM's NICs and addresses and plugs/unplugs their cables; vm_reconfigure
 changes a stopped VM's network, RAM or vCPUs.
 iso_list / iso_fetch and vm_create iso=... deploy=... install an OS from an ISO into a new
 image (Windows unattended), and a VM of it.
 vm_disk / vm_cdrom add disks and a CD drive, vm_options sets notes, tags, autostart and
 protection, vm_clone copies a stopped VM; image_manage and storage_status manage images and disk.
 vm_ports forwards host ports to a guest, vm_firewall filters its traffic (live), network_status shows
 every VM's network; image_manage action=import + vm_cloudinit make VMs of Linux cloud images.
 backup_create / backup_restore / backup_schedule back VMs up; long operations are tasks (task_info
 wait=...); vm_metrics is a VM's (or the host's) usage history.
 session_timeline exports a VM's session (calls, events, crashes) for a human.
 device_add / device_del hot-plug devices (test devices, disks, NICs) to exercise probe/remove.
 kernel_bisect finds the commit that introduced a bug (build, boot, test per step).
 build_qemu builds a patched or modified QEMU; vm_create qemu_build runs VMs on it.
 repro_run runs a reproducer N times from the same state in parallel clones and reports the
 crash rate and the distinct crash signatures: for races and other intermittent bugs.
 mem_analyze runs Volatility 3 over a memory dump (hidden processes/drivers, hooks, handles).
 vm_create record=true + vm_replay: deterministic re-execution of a recorded run, with
 reverse debugging in gdb (dbg_command reverse-continue / reverse-stepi).
 cov_run: kernel code coverage (KCOV) of one command; needs a kernel built with preset fuzz.
 ioctl_send: ioctls, reads and writes on a driver's device (Linux and Windows): status, output, crash.
 fuzz_run: coverage-guided fuzzing of a device or a command in clones of a VM; distinct crashes with
 the input that causes each.

Kernel/driver development:
 - build_linux_kernel builds a tree from a host workspace (debug baseline: DWARF5 debug info,
   gdb scripts, no KASLR, pvpanic; presets add KASAN/lockdep). Builds are asynchronous:
   poll build_status with wait_s.
 - vm_create with kernel=<build_id> boots that kernel directly on the image's root disk.
 - build_linux_module builds an out-of-tree module against a kernel build; guest_file_push
   copies the .ko into the VM (then insmod via guest_exec).
 - For the image's own distro kernel, modules can also be built inside the guest if the
   image has headers (see the image description).
 - dbg_attach attaches gdb (vmlinux + Linux gdb scripts) to the VM's gdbstub; use dbg_break,
   dbg_continue, dbg_backtrace, dbg_registers, dbg_eval and dbg_command (any gdb command,
   e.g. lx-dmesg, lx-lsmod, 'x/16gx $rsp'). Pass module_builds so breakpoints in your module
   resolve when it loads. mem_read reads memory without a debugger.
 - kernel_symbols fetches the vmlinux of a distribution's kernel (vm_quick_create): do it once, before
   dbg_attach, linux_dump, mem_analyze or crash_report on such a VM.
 - dbg_user puts gdb (Windows: cdb) on one process of a guest (pid, name or a command to start); the same
   dbg_* tools then work on it while the guest runs on.
 - linux_dump: post-mortem without a live debugger. QEMU dumps the VM's memory (seconds, works
   on a panicked or hung VM) and crash/drgn analyze it on the host; the result names the faulting
   line ("fault"). Follow-up calls reuse the dump, so the VM can be restored meanwhile. For the
   faulting task's own stack in the dump, make oopses panic first
   (echo 1 > /proc/sys/kernel/panic_on_oops); otherwise the task is gone and the log has the trace.
 - Windows: images with os "windows" boot with kernel debugging on COM2. kd_attach runs
   kd.exe in a second Windows VM (debugger_vm_id) wired to the target's debug port; then
   kd_command ('!analyze -v', 'k', 'lm', 'bp', 'g'...), kd_break and kd_detach. Copy test-signed
   drivers: build_windows_driver (C sources -> signed .sys + PDB; kmdf=1.15..1.33 for KMDF), then
   win_driver_load (copy, register, params, sc start; pnp=true binds a PnP driver to a
   root-enumerated test device so AddDevice and the PnP/power callbacks run; verifier="standard"
   turns Driver Verifier on for it, rebooting the VM once). kd_dump returns bugcheck_stack, the
   bugchecking thread's stack: for Verifier bugchecks (0xC1, 0xC4, 0xD6) trust it over !analyze. Every build's PDB is published to qfa's
   symbol cache, so kd resolves mydrv!... without extra steps.
   kdcom is slow (~10 KB/s, !analyze -v ~15 min); for KDNET (~13x faster) create the target
   with no_hyperv=true, run kd_configure transport=net, then kd_attach transport=net (snapshots
   still work). transport=syndbg (target created with hv_syndbg=true) is as fast and keeps the
   Hyper-V enlightenments, but such a VM cannot be snapshotted.
   For a crash (bugcheck, guest_panicked event) or any frozen state, kd_dump is fastest: QEMU
   dumps the target's memory, qfa hot-plugs it into the debugger VM as a disk and kd opens it
   (~10 s, no debug link, any transport); then kd_command and kd_detach as usual. Symbols come from qfa's
   persistent cache (kd_symbols), so debugger VMs need no network.
 - Secure Kernel (VBS, VTL1): profile securekernel, or vm_create vbs=true + win_vbs enable;
   win_securekernel finds securekernel.exe and VTL1's CR3 and resolves its symbols; break in VTL1
   with dbg_attach symbols=[{"module":"securekernel"}] + dbg_break location=securekernel!function.
 - image_create_from_vm turns a prepared VM (packages installed, configured) into a new base image.
 - After a crash, crash_collect packs all there is to know about it (report, registers, memory, serial log)
   into one artifact, before you restore a snapshot. proc_dump dumps a live user process, proc_stacks
   shows where its threads hang and who has the locks; sym_lookup resolves Windows symbols without kd.
   module_dump finds hooks and patches: it compares a driver or program in memory with its file.
 - dbg_trace logs registers, memory and callers at kernel functions without stopping for you, on distro kernels
   and Windows too. vm_rules has the server act on events by itself: on a crash collect it, restore, run again.
 - guest_file_pull copies guest files of any size (dumps, drivers, logs) to the host as artifacts, which
   outlive the VM; artifact_save keeps a memory dump or capture. guest_exec background=true runs long commands.
   Boots and profiles that take longer than 45 s return a task and go on: task_info task_id wait=45, again until it
   has ended; its result is what the call would have returned.

Outputs are capped; use cursors (serial_read) and max_bytes to page through long output.`

// Server wires MCP tools to the VM manager.
type Server struct {
	// Auth: users and roles (nil or off: no access control).
	Auth  *auth.Store
	mgr   *vmm.Manager
	bld   *build.Builder
	bis   *bisect.Bisector
	audit *audit.Log
	srv   *mcp.Server
	// Activity, if set, receives every tool call as it starts and ends
	// (the web UI's live view).
	Activity *activity.Log
	// GC, if set, serves the gc tool; GCAge is its default older_than.
	GC    *gc.Collector
	GCAge time.Duration
	// uiSession is the web UI's in-process session (UITools).
	uiSession atomic.Pointer[mcp.ServerSession]
}

// New builds the MCP server with all tools registered.
func New(mgr *vmm.Manager, bld *build.Builder, bis *bisect.Bisector, al *audit.Log) *Server {
	s := &Server{mgr: mgr, bld: bld, bis: bis, audit: al}
	s.srv = mcp.NewServer(&mcp.Implementation{Name: "qfa", Title: "QEMU for Agents", Version: Version},
		&mcp.ServerOptions{Instructions: instructions})
	s.register()
	s.registerDebug()
	s.registerLinuxDump()
	s.registerMemAnalyze()
	s.registerReplay()
	s.registerCoverage()
	s.registerFork()
	s.registerKD()
	s.registerWin()
	s.registerBisect()
	s.registerOps()
	s.registerISOTools()
	s.registerAdminTools()
	s.registerBackupTools()
	s.registerCollect()
	s.registerTrace()
	s.registerFuzz()
	s.registerIoctl()
	s.registerNetTools()
	s.registerAuthTools()
	s.registerAccess()
	s.registerProfiles()
	s.registerPageWalk()
	s.registerQuick()
	s.registerGuide()
	return s
}

// MCP returns the underlying MCP server.
func (s *Server) MCP() *mcp.Server { return s.srv }

func addTool[In, Out any](s *Server, t *mcp.Tool, h mcp.ToolHandlerFor[In, Out]) {
	mcp.AddTool(s.srv, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		start := time.Now()
		args := redact(in)
		session := ""
		if req != nil && req.Session != nil {
			session = req.Session.ID()
			if req.Session == s.uiSession.Load() {
				session = UISession
			}
		}
		id, err := s.identity(req)
		readOnly := t.Annotations != nil && t.Annotations.ReadOnlyHint
		if err == nil && id != nil && !auth.Allowed(id.Role, t.Name, readOnly) {
			err = fmt.Errorf("%w: %s (%s) may not call %s", auth.ErrDenied, id.User, id.Role, t.Name)
		}
		if err == nil && id != nil {
			err = s.checkVMs(id, t.Name, readOnly, args)
		}
		user := ""
		if id != nil {
			user = id.User
			ctx = auth.With(ctx, id)
		}
		if err != nil {
			if s.audit != nil {
				s.audit.Write(audit.Entry{Time: start.UTC(), Tool: t.Name, Session: session, User: user, Args: args, Error: err.Error()})
			}
			var zero Out
			return nil, zero, err
		}
		var callID int64
		if s.Activity != nil {
			vmID := ""
			if m, ok := args.(map[string]any); ok {
				vmID, _ = m["vm_id"].(string)
			}
			callID = s.Activity.Start(t.Name, session, user, vmID, args)
		}
		res, out, err := h(ctx, req, in)
		if s.Activity != nil {
			s.Activity.Finish(callID, activityOutput(out), err)
		}
		e := audit.Entry{Time: start.UTC(), Tool: t.Name, Session: session, User: user, Args: args, OK: err == nil, DurationMS: time.Since(start).Milliseconds()}
		if err != nil {
			e.Error = err.Error()
		}
		if s.audit != nil {
			s.audit.Write(e)
		}
		return res, out, err
	})
}

// UIUserMeta is the _meta key the web UI's in-process session names its
// signed-in user with (trusted from that session only).
const UIUserMeta = "qfa.dev/user"

// identity is who calls a tool: the web UI's user (from the UI session's
// _meta), or the bearer token's (an MCP client over HTTP). With access
// control off it is nil (everyone may do everything, as before).
func (s *Server) identity(req *mcp.CallToolRequest) (*auth.Identity, error) {
	if !s.Auth.Enabled() {
		return nil, nil
	}
	if req == nil {
		return nil, errors.New("unauthenticated")
	}
	if req.Session != nil && req.Session == s.uiSession.Load() {
		if req.Params != nil {
			if m, ok := req.Params.GetMeta()[UIUserMeta].(map[string]any); ok {
				name, _ := m["user"].(string)
				role, _ := m["role"].(string)
				all, _ := m["all_vms"].(bool)
				if name != "" && auth.Role(role).Valid() {
					return &auth.Identity{User: name, Role: auth.Role(role), Via: "session", AllVMs: all}, nil
				}
			}
		}
		return nil, errors.New("unauthenticated: the web UI call names no user")
	}
	if req.Extra != nil && req.Extra.TokenInfo != nil {
		if id, ok := req.Extra.TokenInfo.Extra["identity"].(*auth.Identity); ok {
			return id, nil
		}
	}
	// stdio: the local user who started qfa-server.
	if req.Extra == nil || req.Extra.Header == nil {
		return &auth.Identity{User: "stdio", Role: auth.Admin, Via: "stdio"}, nil
	}
	return nil, errors.New("unauthenticated")
}

// secretKeys are fields never logged nor shown in the activity feed
// (passwords, a new API token).
var secretKeys = map[string]bool{"password": true, "old_password": true, "secret": true, "passwd": true, "plain_text_passwd": true}

// hideSecrets masks secretKeys anywhere in a decoded JSON value.
func hideSecrets(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if secretKeys[k] {
				if s, ok := e.(string); !ok || s != "" {
					x[k] = "<hidden>"
				}
				continue
			}
			hideSecrets(e)
		}
	case []any:
		for _, e := range x {
			hideSecrets(e)
		}
	}
}

// redact keeps audit lines small: large string fields (file contents) are
// replaced by their size.
func redact(in any) any {
	b, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return in
	}
	hideSecrets(m)
	for k, v := range m {
		if str, ok := v.(string); ok && len(str) > 512 {
			m[k] = fmt.Sprintf("<%d bytes>", len(str))
		}
	}
	return m
}

// activityOutput is a tool's result for the activity view: JSON with long
// strings shortened, capped at 4 KiB.
func activityOutput(out any) string {
	v := shorten(out, 0)
	hideSecrets(v)
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return ""
	}
	if len(b) > 4<<10 {
		return string(b[:4<<10]) + "…"
	}
	return string(b)
}

// shorten walks a JSON-like value cutting strings over 1 KiB.
func shorten(v any, depth int) any {
	if depth == 0 {
		b, err := json.Marshal(v)
		if err != nil {
			return nil
		}
		if json.Unmarshal(b, &v) != nil {
			return nil
		}
	}
	switch x := v.(type) {
	case string:
		if len(x) > 1<<10 {
			return x[:1<<10] + fmt.Sprintf("… <%d bytes>", len(x))
		}
	case map[string]any:
		for k, e := range x {
			x[k] = shorten(e, depth+1)
		}
	case []any:
		for i, e := range x {
			x[i] = shorten(e, depth+1)
		}
	}
	return v
}

func capInt(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

// ---------------------------------------------------------------- types

type vmRef struct {
	VMID string `json:"vm_id" jsonschema:"VM id returned by vm_create"`
}

type empty struct{}

type imagesOut struct {
	Images []vmm.Image `json:"images"`
	Hint   string      `json:"hint,omitempty"`
}

type createIn struct {
	Profile      string              `json:"profile,omitempty" jsonschema:"build a standard setup from vm_profiles (e.g. linux-module, windows-driver, securekernel): image, kernel, network, debugger VM, snapshot 'clean'; fields given here override the profile's. Returns the setup, with the playbook in profile.next, or a task if it takes longer than wait"`
	Image        string              `json:"image,omitempty" jsonschema:"base image name from vm_list_images (required without profile)"`
	Name         string              `json:"name,omitempty" jsonschema:"free-form label for humans"`
	RAM          string              `json:"ram,omitempty" jsonschema:"guest RAM, e.g. 4G (default 4G)"`
	CPUs         int                 `json:"cpus,omitempty" jsonschema:"vCPUs (default 2)"`
	Network      string              `json:"network,omitempty" jsonschema:"none (default: no network at all), isolated (internet only: the host, the LAN and private addresses are unreachable; for downloads in untrusted guests) or nat (unfiltered outbound access, including the host's network)"`
	DiskGiB      int                 `json:"disk_gib,omitempty" jsonschema:"disk size in GiB (default: base image size)"`
	Kernel       string              `json:"kernel,omitempty" jsonschema:"optional kernel build id (from build_linux_kernel) to boot directly instead of the image's own kernel"`
	Append       string              `json:"kernel_append,omitempty" jsonschema:"extra kernel command line for kernel boots (console=ttyS0, root= and nokaslr are already set)"`
	NoHyperV     bool                `json:"no_hyperv,omitempty" jsonschema:"Windows only: disable the Hyper-V enlightenments (slower guest). Required for a KDNET target (kd_configure transport=net), since with them Windows routes KDNET to a hypervisor channel QEMU does not provide"`
	HvSyndbg     bool                `json:"hv_syndbg,omitempty" jsonschema:"Windows only: add QEMU's Hyper-V synthetic debugger for kd transport syndbg (KDNET while keeping the enlightenments). QEMU cannot snapshot such a VM, so snapshot_create/restore will fail"`
	VBS          bool                `json:"vbs,omitempty" jsonschema:"Windows only: expose VT-x (nested virtualization) so Windows can run its hypervisor: VBS, the Secure Kernel (VTL1), HVCI. The guest is slower; turn VBS on inside Windows with win_vbs"`
	Stealth      bool                `json:"stealth,omitempty" jsonschema:"hide that the guest is a VM: no hypervisor CPUID bit or KVM signature, no Hyper-V enlightenments (implies no_hyperv), a real CPU (cpu, default: a desktop part at the host's clock) with its cores, threads and caches, and a real OEM machine of its era (Dell, HP, Lenovo or a home-built ASUS) in SMBIOS (BIOS, serials, memory modules, caches, ports, slots, sensors, fans) and ACPI, 8 GB of RAM (16 for workstations) unless ram is given, a SATA disk of a real model sized as such, Intel NICs with the OEM's MACs, a real monitor's EDID at 1920x1080, an invariant TSC, the OEM's and Microsoft's Secure Boot keys (secure_boot), no virtio RNG, balloon, pvpanic or QEMU USB/PCI ids. With windows-11-stealth (always stealth) the guest has no virtio device or software at all: its agent is on COM1. Images with a virtio guest agent keep that one virtio-serial device. Stays: QEMU's VGA underneath its ids (on Linux its 1234:1111), VM-exit timing. The identity is fixed per VM. No guest_panicked event (no pvpanic); cannot be a kd debugger VM"`
	SecureBoot   *bool               `json:"secure_boot,omitempty" jsonschema:"stealth VMs: UEFI Secure Boot enforced, with the OEM's PK and KEK and Microsoft's KEK and db, as the era's OEM PCs shipped. Default: on for Windows, off for Linux (whose qfa-built modules are unsigned); the keys are enrolled either way. kd_configure needs it off (Windows blocks kernel debugging under Secure Boot)"`
	CPU          string              `json:"cpu,omitempty" jsonschema:"CPU profile the guest sees instead of the host's CPU: a real part's brand string, family/model/stepping, instruction set, cores and threads (all of them unless cpus is given, as far as the host's threads go). vm_cpu_profiles lists them with which run on this host and match its clock (the guest measures the host's TSC frequency). host keeps the host's CPU. Default: host, or with stealth a desktop part at the host's clock"`
	Record       bool                `json:"record,omitempty" jsonschema:"deterministic record mode (forensic): the VM runs under TCG with an instruction counter and QEMU logs every non-deterministic input, so vm_replay can re-run exactly the same execution, with reverse debugging in gdb. Linux images booting a qfa kernel (kernel) only; no network, no snapshots; several times slower than KVM"`
	QemuBuild    string              `json:"qemu_build,omitempty" jsonschema:"build_qemu build id: run the VM on that QEMU instead of qfa's"`
	Accel        string              `json:"accel,omitempty" jsonschema:"macOS hosts only (system_status host_runtime): tcg emulates the CPU instead of using HVF: several times slower, but gdb can step and set breakpoints, which HVF does not support"`
	HotplugPorts int                 `json:"hotplug_ports,omitempty" jsonschema:"spare PCIe root ports for device_add (default 4, max 8, stealth VMs 6; -1: none)"`
	WaitFor      string              `json:"wait_for_serial,omitempty" jsonschema:"optional regex; return only after it appears on the serial console (e.g. 'login:')"`
	WaitSecs     int                 `json:"wait_timeout_s,omitempty" jsonschema:"timeout for wait_for_serial (default 180, at most 1800)"`
	Wait         *int                `json:"wait,omitempty" jsonschema:"with wait_for_serial or profile: how long this call lasts at most (default 45, 0: do not wait, max 1800; many clients give up after 60 s); then it returns a task to follow with task_info, whose result is this call's, and the work goes on"`
	TTL          string              `json:"ttl,omitempty" jsonschema:"lifetime, e.g. 2h or 3d (default: the server's, see system_status); none: no expiry. An expired VM is stopped, then destroyed after a grace period; vm_ttl extends it"`
	Pinned       bool                `json:"pinned,omitempty" jsonschema:"never expire (for long-lived VMs a human relies on)"`
	ISO          string              `json:"iso,omitempty" jsonschema:"instead of image: boot an installation ISO from iso_list onto a blank disk (disk_gib, default 64 for Windows, 32 otherwise; network default isolated). Windows ISOs install unattended (dockurr/windows); others through the VM's display (web UI). iso_list suggests every setting. The VM returns at once and installs meanwhile"`
	Install      *vmm.InstallOptions `json:"install,omitempty" jsonschema:"ISO VMs: os (windows, linux or other; default detected) and, for Windows, agent (virtio guest tools + guest agent), debug (test signing, kd on COM2, kernel dumps), debuggers (kd.exe; needs network), user"`
	Password     string              `json:"password,omitempty" jsonschema:"ISO VMs (Windows): the local admin's password (default admin)"`
	CloudInit    *vmm.CloudInit      `json:"cloud_init,omitempty" jsonschema:"Linux cloud images: first-boot configuration (vm_cloudinit): user, password, ssh_keys, hostname, packages, runcmd"`
	Ports        []vmm.PortMap       `json:"ports,omitempty" jsonschema:"host ports forwarded to the guest (vm_ports)"`
	Firewall     *vmm.Firewall       `json:"firewall,omitempty" jsonschema:"the VM's firewall (vm_firewall): enabled, in, out, rules"`
	Deploy       *vmm.Deploy         `json:"deploy,omitempty" jsonschema:"ISO VMs: once installed, save the disk as image (deploy.image, a new image name) and optionally create deploy.target (name, ram, cpus, network, ttl, pinned) from it, destroying the ISO VM. auto: when the guest powers off (Windows installs power off when done); else deploy_finish"`
}

type cpuProfilesOut struct {
	Host     string               `json:"host"`
	Profiles []vmm.CPUProfileInfo `json:"profiles"`
}

type createOut struct {
	VM          *vmm.Meta   `json:"vm,omitempty"`
	Profile     *profileOut `json:"profile,omitempty"`
	SerialSeen  string      `json:"serial_output,omitempty"`
	WaitTimeout bool        `json:"wait_timed_out,omitempty"`
	Task        *vmm.Task   `json:"task,omitempty"` // still at it: has the result later
}

type vmListOut struct {
	VMs []vmm.Meta `json:"vms"`
}

// bootWait is how a lifecycle tool waits for the guest after (re)booting.
type bootWait struct {
	WaitFor   string `json:"wait_for_serial,omitempty" jsonschema:"optional regex; return only after it appears on the serial console after the boot (e.g. 'login:')"`
	WaitAgent bool   `json:"wait_for_agent,omitempty" jsonschema:"return only once the guest agent answers (guest_exec works then); for guests without a serial prompt, such as Windows"`
	WaitSecs  int    `json:"wait_timeout_s,omitempty" jsonschema:"timeout for wait_for_serial and wait_for_agent (default 180, at most 1800)"`
	Wait      *int   `json:"wait,omitempty" jsonschema:"how long this call lasts at most while the guest boots (default 45, 0: do not wait, max 1800; many clients give up after 60 s); then it returns a task to follow with task_info, and the wait goes on, up to wait_timeout_s"`
}

type qemuBuildIn struct {
	Src          string   `json:"src,omitempty" jsonschema:"absolute host path of a QEMU source tree in a workspace; omit to build the version qfa ships"`
	Patches      []string `json:"patches,omitempty" jsonschema:"workspace directories with *.patch files (git diff / diff -u, applied with patch -p1 in name order)"`
	NoQfaPatches bool     `json:"no_qfa_patches,omitempty" jsonschema:"do not apply qfa's own patches"`
	Reconfigure  bool     `json:"reconfigure,omitempty" jsonschema:"run configure again (a full rebuild)"`
	WaitSecs     int      `json:"wait_s,omitempty" jsonschema:"wait up to this long for the build (default 600)"`
}

type faultIn struct {
	VMID        string `json:"vm_id" jsonschema:"VM id (Linux)"`
	Kind        string `json:"kind" jsonschema:"slab, page_alloc, usercopy or function"`
	Function    string `json:"function,omitempty" jsonschema:"kind function: the kernel function to fail"`
	Retval      int    `json:"retval,omitempty" jsonschema:"kind function: its return value, e.g. -12 (-ENOMEM)"`
	Probability int    `json:"probability,omitempty" jsonschema:"percent of calls that fail (default 100 with shell, else 10)"`
	Interval    int    `json:"interval,omitempty" jsonschema:"fail at most every Nth call (default 1)"`
	Times       int    `json:"times,omitempty" jsonschema:"stop after this many failures (default: no limit); times=1 with interval N fails exactly the Nth call"`
	Space       int    `json:"space,omitempty" jsonschema:"slab/page_alloc: let the first N bytes pass"`
	Module      string `json:"module,omitempty" jsonschema:"only fail calls made with this loaded module's code on the stack"`
	Shell       string `json:"shell,omitempty" jsonschema:"run this command with injection limited to it (e.g. 'insmod /root/mydrv.ko' or a test); omit to turn injection on system-wide"`
	Sweep       int    `json:"sweep,omitempty" jsonschema:"with shell: run the command up to this many times, failing exactly its 1st, 2nd, 3rd... injectable call (fail-nth), stopping at a kernel bug or when no call is left: every error path, one at a time. Counts the shell's own calls (builtins and redirections, e.g. echo 1 > /sys/...): a program it starts must write /proc/thread-self/fail-nth itself"`
	TimeoutS    int    `json:"timeout_s,omitempty" jsonschema:"for shell (default 60; the whole sweep)"`
	Off         bool   `json:"off,omitempty" jsonschema:"turn this kind of injection off"`
}

type traceIn struct {
	VMID      string   `json:"vm_id" jsonschema:"VM id (Linux)"`
	Shell     string   `json:"shell" jsonschema:"the command to trace (for an external program alone, its own process is traced from the start)"`
	Mode      string   `json:"mode,omitempty" jsonschema:"function_graph (default), function, or events"`
	Functions []string `json:"functions,omitempty" jsonschema:"ftrace filters for the function tracers: names with wildcards ('qfa_*', 'vfs_*'), ':mod:mydrv'"`
	Module    string   `json:"module,omitempty" jsonschema:"trace only this loaded module's functions"`
	Events    []string `json:"events,omitempty" jsonschema:"tracepoints, system:event with wildcards"`
	Probes    []string `json:"probes,omitempty" jsonschema:"kprobes (kprobe_events syntax), traced as events"`
	AllTasks  bool     `json:"all_tasks,omitempty" jsonschema:"trace the whole system, not only the command"`
	MaxBytes  int      `json:"max_bytes,omitempty" jsonschema:"cap on the raw trace returned (default 32768)"`
	BufferKB  int      `json:"buffer_kb,omitempty" jsonschema:"per-CPU trace buffer (default 16384)"`
	TimeoutS  int      `json:"timeout_s,omitempty" jsonschema:"default 60"`
}

type deviceAddIn struct {
	VMID    string         `json:"vm_id" jsonschema:"VM id"`
	Driver  string         `json:"driver" jsonschema:"QEMU device type, e.g. edu, pci-testdev, nvme, virtio-blk-pci, e1000e, usb-storage"`
	Name    string         `json:"name,omitempty" jsonschema:"short name; the device id is qfa_dev_<name>"`
	Props   map[string]any `json:"props,omitempty" jsonschema:"QEMU device properties, e.g. {\"serial\":\"x\"} or {\"bus\":\"...\"}"`
	DiskMiB int            `json:"disk_mib,omitempty" jsonschema:"block devices: size of the fresh disk (default 64)"`
}

type deviceDelIn struct {
	VMID  string `json:"vm_id" jsonschema:"VM id"`
	Name  string `json:"name" jsonschema:"device name or id (device_list)"`
	WaitS int    `json:"wait_s,omitempty" jsonschema:"how long the guest may take to release it (default 30)"`
}

type deviceListOut struct {
	Devices []vmm.Device `json:"devices"`
}

type memRegionIn struct {
	Addr  string `json:"addr" jsonschema:"kernel symbol[+offset] (Linux), 0x... virtual address, or physical address with phys"`
	Len   int    `json:"len" jsonschema:"bytes (max 1 MiB)"`
	Phys  bool   `json:"phys,omitempty"`
	Label string `json:"label,omitempty"`
}

type memDiffIn struct {
	VMID     string        `json:"vm_id" jsonschema:"VM id"`
	Regions  []memRegionIn `json:"regions" jsonschema:"1-32 regions, 8 MiB in all"`
	CPU      int           `json:"cpu,omitempty" jsonschema:"CPU whose page tables translate virtual addresses (default 0)"`
	Shell    string        `json:"shell,omitempty" jsonschema:"diff before/after this guest command"`
	TimeoutS int           `json:"timeout_s,omitempty"`
	From     string        `json:"from,omitempty" jsonschema:"snapshot to diff from"`
	To       string        `json:"to,omitempty" jsonschema:"snapshot to diff to (default: the current state)"`
}

type netCapIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Action   string `json:"action,omitempty" jsonschema:"start, stop or status; omit with shell"`
	Netdev   string `json:"netdev,omitempty" jsonschema:"network backend (default: the VM's first)"`
	Shell    string `json:"shell,omitempty" jsonschema:"capture around this guest command"`
	Snaplen  int    `json:"snaplen,omitempty" jsonschema:"bytes kept per packet (default 256)"`
	List     int    `json:"list,omitempty" jsonschema:"packets listed (default 40)"`
	TimeoutS int    `json:"timeout_s,omitempty"`
}

type timelineIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	Format string `json:"format,omitempty" jsonschema:"markdown (default), html or json"`
}

type timelineOut struct {
	Calls    int    `json:"calls"`
	Errors   int    `json:"failed_calls"`
	Crashes  int    `json:"crashes"`
	Items    int    `json:"items"`
	Markdown string `json:"markdown,omitempty"`
	File     string `json:"file,omitempty"`
}

type crashReportIn struct {
	VMID         string   `json:"vm_id" jsonschema:"VM id"`
	Seq          int64    `json:"seq,omitempty" jsonschema:"crash event seq (events_wait); default: the latest crash (an oops and the panic it caused count as one)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"module build ids whose .ko files resolve module frames (default: the newest builds for the VM's kernel)"`
	MaxBytes     int      `json:"max_bytes,omitempty" jsonschema:"cap on the report text (default 16384)"`
}

type reproIn struct {
	VMID         string   `json:"vm_id" jsonschema:"VM in the state to start every run from (e.g. right after loading the module under test)"`
	Shell        string   `json:"shell,omitempty" jsonschema:"command line run with /bin/sh -c (cmd.exe /c on Windows)"`
	Path         string   `json:"path,omitempty" jsonschema:"program to run instead of shell"`
	Args         []string `json:"args,omitempty"`
	Runs         int      `json:"runs,omitempty" jsonschema:"total runs (default 8, at most 64)"`
	Parallel     int      `json:"parallel,omitempty" jsonschema:"clones running at once (default 4, at most 8); each costs the VM's RAM"`
	TimeoutS     int      `json:"timeout_s,omitempty" jsonschema:"per run (default 60): a command still running then counts as timeout (a hang)"`
	CrashWaitS   int      `json:"crash_wait_s,omitempty" jsonschema:"after the command ends, how long a crash may take to show (default 5)"`
	ModuleBuilds []string `json:"module_builds,omitempty" jsonschema:"module builds for resolving crash stacks (crash_report)"`
	KeepCrashed  bool     `json:"keep_crashed,omitempty" jsonschema:"keep the first clone that crashed, paused at the crash, for inspection (vm_destroy it after)"`
}

type startIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	bootWait
}

type stopIn struct {
	VMID  string `json:"vm_id" jsonschema:"VM id"`
	Force bool   `json:"force,omitempty" jsonschema:"kill at once instead of asking the guest to shut down (a hung guest)"`
}

type rebootIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	TimeoutS int    `json:"timeout_s,omitempty" jsonschema:"how long the guest may take to shut down before QEMU sees the reset (default 180, at most 1800)"`
	bootWait
}

type lifecycleOut struct {
	OK          bool          `json:"ok"`
	Message     string        `json:"message,omitempty"`
	Event       *events.Event `json:"event,omitempty"`
	SerialSeen  string        `json:"serial_output,omitempty"`
	WaitTimeout bool          `json:"wait_timed_out,omitempty"`
	Task        *vmm.Task     `json:"task,omitempty"` // still booting: has the result later
}

// waitBoot applies w to a VM that is booting, with serial output read from
// cursor on.
func waitBoot(ctx context.Context, vm *vmm.VM, cursor int64, w bootWait, out *lifecycleOut) error {
	var re *regexp.Regexp
	if w.WaitFor != "" {
		var err error
		if re, err = regexp.Compile(w.WaitFor); err != nil {
			return fmt.Errorf("wait_for_serial: %w", err)
		}
	}
	if re == nil && !w.WaitAgent {
		return nil
	}
	wctx, cancel := context.WithTimeout(ctx, time.Duration(capInt(w.WaitSecs, 180, 1800))*time.Second)
	defer cancel()
	if re != nil {
		con, err := vm.Console()
		if err != nil {
			return err
		}
		text, _, err := con.WaitFor(wctx, cursor, re)
		out.SerialSeen = tail(text, 4096)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case wctx.Err() != nil:
			out.WaitTimeout = true
			return nil
		case err != nil: // the console closed
			return fmt.Errorf("VM %s stopped while it booted; its last output: %s", vm.ID, tail(out.SerialSeen, 600))
		}
	}
	if w.WaitAgent {
		for {
			pctx, pcancel := context.WithTimeout(wctx, 10*time.Second)
			err := vm.QGA().Ping(pctx)
			pcancel()
			if err == nil {
				break
			}
			if _, err := vm.QMP(); err != nil {
				return fmt.Errorf("VM %s stopped while it booted", vm.ID)
			}
			select {
			case <-wctx.Done():
				if ctx.Err() != nil {
					return ctx.Err()
				}
				out.WaitTimeout = true
				return nil
			case <-time.After(3 * time.Second):
			}
		}
	}
	return nil
}

type okOut struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

type snapIn struct {
	VMID      string `json:"vm_id" jsonschema:"VM id"`
	Name      string `json:"name" jsonschema:"snapshot name ([A-Za-z0-9._-], max 64)"`
	Overwrite bool   `json:"overwrite,omitempty" jsonschema:"replace an existing snapshot with the same name"`
}

type snapOut struct {
	OK         bool   `json:"ok"`
	DurationMS int64  `json:"duration_ms"`
	Note       string `json:"note,omitempty"`
}

type snapListOut struct {
	Snapshots []vmm.Snapshot `json:"snapshots"`
}

type serialReadIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Cursor   *int64 `json:"cursor,omitempty" jsonschema:"absolute offset to read from (from a previous next_cursor or an event); omit to read the tail"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"default 16384, max 262144"`
	Grep     string `json:"grep,omitempty" jsonschema:"optional regex; only matching lines are returned"`
}

type serialReadOut struct {
	Output     string `json:"output"`
	Cursor     int64  `json:"cursor"`
	NextCursor int64  `json:"next_cursor"`
	More       bool   `json:"more,omitempty"`
	Dropped    bool   `json:"older_output_dropped,omitempty"`
}

type serialSendIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Text     string `json:"text,omitempty" jsonschema:"text to type on the serial console"`
	Newline  *bool  `json:"newline,omitempty" jsonschema:"append a newline (default true)"`
	Expect   string `json:"expect,omitempty" jsonschema:"optional regex to wait for in the output that follows (e.g. a shell prompt '# $')"`
	Timeout  int    `json:"timeout_s,omitempty" jsonschema:"timeout for expect (default 30, max 600)"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"cap on returned output (default 16384)"`
}

type serialSendOut struct {
	Output     string `json:"output,omitempty"`
	Matched    bool   `json:"matched"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	NextCursor int64  `json:"next_cursor"`
}

type execIn struct {
	VMID     string   `json:"vm_id" jsonschema:"VM id"`
	Shell    string   `json:"shell,omitempty" jsonschema:"command line run through /bin/sh -c (Linux) or cmd.exe /c (Windows)"`
	Path     string   `json:"path,omitempty" jsonschema:"executable to run directly (instead of shell)"`
	Args     []string `json:"args,omitempty" jsonschema:"arguments for path"`
	Stdin    string   `json:"stdin,omitempty" jsonschema:"data sent to stdin"`
	Timeout  int      `json:"timeout_s,omitempty" jsonschema:"default 60, max 1800; with background default 3600, max 86400"`
	MaxBytes int      `json:"max_bytes,omitempty" jsonschema:"cap per stream (default 32768); the tail is kept"`
	// Background: return the task at once (task_info wait=N follows it).
	Background bool `json:"background,omitempty" jsonschema:"return at once with a task: task_info task_id wait=N waits for it and gives exit code and output (while it runs, the end of what it printed so far), task_cancel kills the command, and so does the timeout"`
}

type fileReadIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Path     string `json:"path" jsonschema:"absolute guest path"`
	Offset   int64  `json:"offset,omitempty" jsonschema:"start at this byte, to page through a file"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"default 65536, max 1048576"`
}

type fileReadOut struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding" jsonschema:"utf8 or base64"`
	Bytes    int    `json:"bytes"`
	EOF      bool   `json:"eof"`
}

type fileWriteIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Path     string `json:"path" jsonschema:"absolute guest path (created or truncated)"`
	Content  string `json:"content" jsonschema:"file content"`
	Encoding string `json:"encoding,omitempty" jsonschema:"utf8 (default) or base64"`
}

type eventsIn struct {
	VMID    string   `json:"vm_id" jsonschema:"VM id"`
	After   int64    `json:"after_seq,omitempty" jsonschema:"only events with seq greater than this (use the last seq you saw)"`
	Types   []string `json:"types,omitempty" jsonschema:"filter by class (crash, lifecycle, snapshot) or type (kernel_panic, oops, kasan, guest_panicked, ...)"`
	Timeout int      `json:"timeout_s,omitempty" jsonschema:"how long to wait for a matching event (default 0 = don't wait, max 1800)"`
}

type eventsOut struct {
	Events  []events.Event `json:"events"`
	LastSeq int64          `json:"last_seq"`
}

type commitIn struct {
	VMID        string `json:"vm_id" jsonschema:"VM to turn into an image; it is powered off (ACPI) first"`
	Name        string `json:"name" jsonschema:"new image name ([A-Za-z0-9._-])"`
	Description string `json:"description,omitempty" jsonschema:"what the image contains, shown in vm_list_images"`
	Stealth     bool   `json:"stealth,omitempty" jsonschema:"every VM of the new image is a stealth VM (for an image whose guest no longer has virtio drivers, such as windows-11-stealth)"`
	Agent       string `json:"agent,omitempty" jsonschema:"the guest agent's channel in the new image: virtio-serial (default: the parent's) or isa-serial (COM1; a Windows agent run as qemu-ga -m isa-serial -p COM1)"`
}

type commitOut struct {
	Image vmm.Image `json:"image"`
	Note  string    `json:"note"`
}

type kernelBuildIn struct {
	Src         string   `json:"src" jsonschema:"absolute host path of the kernel source tree (must be inside QFA_WORKSPACES)"`
	Preset      string   `json:"preset,omitempty" jsonschema:"default, kasan, lockdep, full, fuzz (KASAN + KCOV coverage for cov_run and coverage-guided fuzzers + fault injection), or faults (KASAN + fault injection for fault_inject)"`
	Config      []string `json:"config,omitempty" jsonschema:"extra Kconfig lines, e.g. CONFIG_DEBUG_LIST=y"`
	Reconfigure bool     `json:"reconfigure,omitempty" jsonschema:"regenerate .config from defconfig + kvm_guest.config (otherwise the previous config of this tree is reused)"`
	Jobs        int      `json:"jobs,omitempty" jsonschema:"parallel make jobs (default 8)"`
	WaitSecs    int      `json:"wait_s,omitempty" jsonschema:"wait up to this long for the build to finish before returning (default 0, max 1800)"`
}

type moduleBuildIn struct {
	Src      string `json:"src" jsonschema:"absolute host path of the module source (a kbuild Makefile with obj-m), inside QFA_WORKSPACES"`
	Kernel   string `json:"kernel_build" jsonschema:"kernel build id to build against"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"wait up to this long (default 120, max 1800)"`
}

type buildStatusIn struct {
	BuildID  string `json:"build_id" jsonschema:"build id"`
	WaitSecs int    `json:"wait_s,omitempty" jsonschema:"wait up to this long for the build to finish (default 0, max 1800)"`
	LogLines int    `json:"log_lines,omitempty" jsonschema:"lines of build log to include (default 40, max 400)"`
}

type buildListOut struct {
	Builds []build.Status `json:"builds"`
}

type pushIn struct {
	VMID    string `json:"vm_id" jsonschema:"VM id"`
	BuildID string `json:"build_id" jsonschema:"build whose artifact to copy"`
	File    string `json:"file" jsonschema:"artifact file name, e.g. hello.ko"`
	Dest    string `json:"dest" jsonschema:"absolute destination path in the guest"`
}

type qmpIn struct {
	VMID      string         `json:"vm_id" jsonschema:"VM id"`
	Command   string         `json:"command" jsonschema:"QMP command, e.g. query-status, stop, cont, system_reset, dump-guest-memory, human-monitor-command"`
	Arguments map[string]any `json:"arguments,omitempty" jsonschema:"QMP arguments object"`
}

type qmpOut struct {
	Return any `json:"return"`
}

// ---------------------------------------------------------------- tools

func (s *Server) register() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}

	addTool(s, &mcp.Tool{Name: "vm_cpu_profiles", Description: "List the CPU profiles vm_create cpu= accepts: real processors (brand, family/model/stepping, cores, threads, L3) presented through QEMU's model of their microarchitecture, i.e. their instruction set. Under KVM only the host's vendor and generation or older run (runs_here); the guest measures the host's clock, so a profile with matches_host_clock is the convincing one; vcpus is what the profile gets on this host; stealth_default marks the one a stealth VM gets without cpu.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, cpuProfilesOut, error) {
			return nil, cpuProfilesOut{Host: vmm.HostCPUBrand(), Profiles: vmm.CPUProfiles()}, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_list_images", Description: "List base disk images VMs can be created from.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, imagesOut, error) {
			imgs, err := s.mgr.Images(ctx)
			out := imagesOut{Images: imgs}
			if len(imgs) == 0 {
				out.Hint = "no images: an operator must place <name>.qcow2 (and optional <name>.json) in the qfa images directory"
			}
			return nil, out, err
		})

	addTool(s, &mcp.Tool{Name: "vm_create", Description: "Create and boot a disposable VM from a base image (copy-on-write; the image is never modified). Returns once QEMU is up, or once wait_for_serial matches. With profile (see vm_profiles), builds a whole standard setup and returns when it is ready. What takes longer than wait (45 s) goes on as the task returned."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in createIn) (*mcp.CallToolResult, createOut, error) {
			start := time.Now()
			if in.Profile != "" {
				out, t, err := orTask(ctx, s, start, in.Wait, "vm_profile", "", fmt.Sprintf("Profile %s: VM %s", in.Profile, in.Name),
					func(ctx context.Context, t *vmm.TaskRun) (createOut, error) { return s.createProfile(ctx, t, in) })
				if t != nil {
					out.Task = t
				}
				return nil, out, err
			}
			if in.Image == "" && in.ISO == "" {
				return nil, createOut{}, errors.New("image is required (or iso, or a profile: see vm_profiles; without any image yet, vm_quick_create makes a VM of a system it downloads)")
			}
			if _, err := regexp.Compile(in.WaitFor); err != nil {
				return nil, createOut{}, fmt.Errorf("wait_for_serial: %w", err)
			}
			ttl, err := parseTTL(in.TTL)
			if err != nil {
				return nil, createOut{}, err
			}
			vm, err := s.mgr.Create(ctx, vmm.CreateOptions{TTL: ttl, Pinned: in.Pinned, Image: in.Image, Name: in.Name, RAM: in.RAM, CPUs: in.CPUs, Network: in.Network, DiskGiB: in.DiskGiB, Kernel: in.Kernel, KernelAppend: in.Append, NoHyperV: in.NoHyperV, HvSyndbg: in.HvSyndbg, VBS: in.VBS, Stealth: in.Stealth, CPU: in.CPU, SecureBoot: in.SecureBoot, Record: in.Record, QemuBuild: in.QemuBuild, Accel: in.Accel, HotplugPorts: in.HotplugPorts, ISO: in.ISO, Install: installOf(in), Deploy: in.Deploy, CloudInit: in.CloudInit, Ports: in.Ports, Firewall: in.Firewall})
			if err != nil {
				return nil, createOut{}, err
			}
			meta := vm.Meta
			lo, err := s.bootTask(ctx, start, vm, 0, bootWait{WaitFor: in.WaitFor, WaitSecs: in.WaitSecs, Wait: in.Wait}, lifecycleOut{})
			if err != nil {
				return nil, createOut{}, err
			}
			out := createOut{VM: &meta, SerialSeen: lo.SerialSeen, WaitTimeout: lo.WaitTimeout, Task: lo.Task}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "vm_list", Description: "List VMs managed by qfa.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, vmListOut, error) {
			out := vmListOut{VMs: []vmm.Meta{}}
			for _, vm := range s.visibleVMs(ctx) {
				out.VMs = append(out.VMs, vm.Meta)
			}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "vm_status", Description: "Container state, QEMU run state (running, paused, guest-panicked, ...), guest agent availability, last event seq and serial cursor; debugger, kd and hypervisor_kd: the sessions attached and their state; halted_by: the debugger that holds the whole guest halted (then nothing in it answers).", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, *vmm.Status, error) {
			st, err := s.mgr.Status(ctx, in.VMID)
			return nil, st, err
		})

	addTool(s, &mcp.Tool{Name: "vm_destroy", Description: "Kill the VM and delete its disk overlay and snapshots.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.Destroy(ctx, in.VMID); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true}, nil
		})

	addTool(s, &mcp.Tool{Name: "crash_report", Description: "Decode a crash: the report text, a title and a stable signature (no addresses: equal signatures are the same bug), the culprit frame with source context, and the stack resolved to file:line (Linux: vmlinux of the VM's kernel build and the .ko of module builds; Windows: bugcheck code and parameters, plus !analyze -v's bucket and stack when a kd session is open). 'seen' counts reports with that signature since the server started. Defaults to the latest crash.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in crashReportIn) (*mcp.CallToolResult, *vmm.CrashReport, error) {
			r, err := s.mgr.CrashReport(ctx, in.VMID, vmm.CrashReportOptions{Seq: in.Seq, ModuleBuilds: in.ModuleBuilds, MaxBytes: capInt(in.MaxBytes, 16<<10, 256<<10)})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "repro_run", Description: "Run a reproducer many times from the VM's current state, in parallel clones (vm_fork), and report how often it crashes and with which crash signatures (crash_report): for intermittent bugs, races and flaky tests. Every run starts from the same instant (each clone restores a snapshot between runs). The source VM is not touched; the clones are destroyed afterwards unless keep_crashed keeps the first crashed one. Not for VMs with hv_syndbg or kd attached."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in reproIn) (*mcp.CallToolResult, *vmm.ReproResult, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, nil, err
			}
			path, args := in.Path, in.Args
			if in.Shell != "" {
				if vm.OS == "windows" {
					path, args = "cmd.exe", []string{"/c", in.Shell}
				} else {
					path, args = "/bin/sh", []string{"-c", in.Shell}
				}
			}
			if path == "" {
				return nil, nil, fmt.Errorf("give shell or path")
			}
			r, err := s.mgr.ReproRun(ctx, in.VMID, vmm.ReproOptions{Path: path, Args: args, Runs: capInt(in.Runs, 8, 64), Parallel: capInt(in.Parallel, 4, 8),
				Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second, CrashWait: time.Duration(capInt(in.CrashWaitS, 5, 120)) * time.Second,
				ModuleBuilds: in.ModuleBuilds, KeepCrashed: in.KeepCrashed})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "fault_inject", Description: "Linux kernel fault injection, to exercise a driver's error paths (where leaks, double frees and use-after-free hide): kind slab (kmalloc fails), page_alloc, usercopy (copy_from/to_user fail) or function (a function marked ALLOW_ERROR_INJECTION returns retval). With shell, injection is limited to that command (task filter) and turned off afterwards; returns its result, the number of injected failures with their stacks, and any crash. Without shell, it stays on system-wide until off=true. module limits failures to calls with that module's code on the stack. Needs a kernel built with preset faults or fuzz."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in faultIn) (*mcp.CallToolResult, *vmm.FaultResult, error) {
			r, err := s.mgr.FaultInject(ctx, in.VMID, vmm.FaultOptions{Kind: in.Kind, Function: in.Function, Retval: in.Retval, Probability: in.Probability,
				Interval: in.Interval, Times: in.Times, Space: in.Space, Module: in.Module, Shell: in.Shell, Sweep: min(in.Sweep, 500), Off: in.Off,
				Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "trace_run", Description: "Trace one command in a Linux guest with ftrace and summarize: mode function_graph (default; calls and time per kernel function, children included), function (call counts), or events (tracepoints such as sched:sched_switch, kmem:kmalloc, irq:*, and kprobes defined in probes, e.g. 'p:open do_sys_openat2 dfd=%di' or 'r:open_ret do_sys_openat2 ret=$retval'). functions/module narrow the function tracers (e.g. module=mydrv traces only its functions). Only the command's process and children are traced unless all_tasks. Returns the summary, the trace (capped) and the command's result."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in traceIn) (*mcp.CallToolResult, *vmm.TraceResult, error) {
			r, err := s.mgr.TraceRun(ctx, in.VMID, vmm.TraceOptions{Shell: in.Shell, Mode: in.Mode, Functions: in.Functions, Module: in.Module, Events: in.Events,
				Probes: in.Probes, AllTasks: in.AllTasks, MaxBytes: capInt(in.MaxBytes, 32<<10, 1<<20), BufferKB: capInt(in.BufferKB, 16<<10, 256<<10),
				Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "device_add", Description: "Hot-plug a device into a running VM, to exercise a driver's probe path (and later, with device_del, its remove path) without rebooting: any QEMU device type (driver), e.g. a test device (edu, pci-testdev), a disk (virtio-blk-pci, nvme, usb-storage: a fresh disk of disk_mib is created), a NIC (e1000e), with props as QEMU device properties. PCI devices go to one of the VM's spare PCIe root ports (4 per VM); the guest must handle PCIe hot-plug (Linux: CONFIG_HOTPLUG_PCI_PCIE, in distro kernels and in qfa's kernel baseline; Windows: built in). Hot-added devices are part of the VM's state: remove them before restoring a snapshot taken without them, or forking."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in deviceAddIn) (*mcp.CallToolResult, *vmm.Device, error) {
			d, err := s.mgr.DeviceAdd(ctx, in.VMID, vmm.DeviceOptions{Driver: in.Driver, Name: in.Name, Props: in.Props, DiskMiB: in.DiskMiB})
			return nil, d, err
		})

	addTool(s, &mcp.Tool{Name: "device_del", Description: "Unplug a hot-added device (an orderly PCIe/ACPI hot-unplug: the guest is asked to release it) and wait for the guest to do so. A timeout is a finding: the driver's remove path is stuck or the guest ignored the request (serial_read, crash_report). A device's disk is deleted with it."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in deviceDelIn) (*mcp.CallToolResult, okOut, error) {
			msg, err := s.mgr.DeviceDel(ctx, in.VMID, in.Name, time.Duration(capInt(in.WaitS, 30, 600))*time.Second)
			if err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true, Message: msg}, nil
		})

	addTool(s, &mcp.Tool{Name: "device_list", Description: "List a VM's hot-added devices.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, deviceListOut, error) {
			l, err := s.mgr.Devices(ctx, in.VMID)
			return nil, deviceListOut{Devices: l}, err
		})

	addTool(s, &mcp.Tool{Name: "mem_diff", Description: "What changed in guest memory: regions (Linux kernel symbols with offsets like 'jiffies' or 'init_task+0x10', virtual addresses translated with a CPU's page tables, or physical with phys) compared before and after a command (shell: 'what did this IOCTL change?'), or between snapshots (from, and to; default now: the current state is kept in a temporary snapshot and restored). Returns changed byte runs and changed aligned 64-bit values per region."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in memDiffIn) (*mcp.CallToolResult, *vmm.MemDiffResult, error) {
			var regs []vmm.MemRegion
			for _, r := range in.Regions {
				regs = append(regs, vmm.MemRegion{Addr: r.Addr, Len: r.Len, Phys: r.Phys, Label: r.Label})
			}
			res, err := s.mgr.MemDiff(ctx, in.VMID, vmm.MemDiffOptions{Regions: regs, CPU: in.CPU, Shell: in.Shell, From: in.From, To: in.To,
				Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second})
			return nil, res, err
		})

	addTool(s, &mcp.Tool{Name: "net_capture", Description: "Capture a VM's network traffic with QEMU (filter-dump: nothing runs in the guest) into a pcap file and summarize it: packets per protocol, flows, and the first packets one line each (arp, ipv4/6, tcp flags, udp, dns, dhcp, icmp). With shell, captures around that guest command; otherwise action start, then stop (or status). For network drivers; needs a VM with a NIC (network nat)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in netCapIn) (*mcp.CallToolResult, *vmm.NetCaptureResult, error) {
			r, err := s.mgr.NetCapture(ctx, in.VMID, vmm.NetCaptureOptions{Action: in.Action, Netdev: in.Netdev, Shell: in.Shell, Snaplen: in.Snaplen,
				List: capInt(in.List, 40, 500), Timeout: time.Duration(capInt(in.TimeoutS, 60, 1800)) * time.Second})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "session_timeline", Description: "Export a VM's debugging session as a timeline for a human to review: every agent tool call about the VM (from the audit log, with arguments, duration and errors) and the VM's events (crashes, lifecycle, snapshots, devices), in time order. Formats: markdown (returned), html (a self-contained page written to the VM's directory; the web UI serves it at /ui/api/vms/<id>/timeline) or json.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in timelineIn) (*mcp.CallToolResult, timelineOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, timelineOut{}, err
			}
			tl, err := timeline.Build(audit.Files(filepath.Join(s.mgr.Root(), "audit.jsonl")), vm.Meta, vm.Events.Since(0, nil))
			if err != nil {
				return nil, timelineOut{}, err
			}
			out := timelineOut{Calls: tl.Calls, Errors: tl.Errors, Crashes: tl.Crashes, Items: len(tl.Items)}
			var b bytes.Buffer
			switch in.Format {
			case "", "markdown", "md":
				tl.Markdown(&b)
				out.Markdown = b.String()
				if len(out.Markdown) > 256<<10 {
					out.Markdown = out.Markdown[:256<<10] + "\n... (cut; format html or json writes it all)"
				}
				return nil, out, nil
			case "html":
				tl.HTML(&b)
			case "json":
				enc := json.NewEncoder(&b)
				enc.SetIndent("", " ")
				_ = enc.Encode(tl)
			default:
				return nil, out, fmt.Errorf("format must be markdown, html or json")
			}
			out.File = filepath.Join(vm.Dir(), "timeline."+map[string]string{"html": "html", "json": "json"}[in.Format])
			return nil, out, os.WriteFile(out.File, b.Bytes(), 0o644)
		})

	addTool(s, &mcp.Tool{Name: "vm_start", Description: "Boot a stopped VM again (stopped by vm_stop, from the web UI, or exited on its own): a cold boot from its disk, with the same disk, firmware variables and snapshots. Record/replay VMs cannot be restarted.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in startIn) (*mcp.CallToolResult, lifecycleOut, error) {
			start := time.Now()
			if _, err := regexp.Compile(in.WaitFor); err != nil {
				return nil, lifecycleOut{}, fmt.Errorf("wait_for_serial: %w", err)
			}
			if err := s.mgr.Start(ctx, in.VMID); err != nil {
				return nil, lifecycleOut{}, err
			}
			out := lifecycleOut{OK: true, Message: "VM started (cold boot)"}
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, out, err
			}
			out, err = s.bootTask(ctx, start, vm, 0, in.bootWait, out)
			return nil, out, err
		})

	addTool(s, &mcp.Tool{Name: "vm_stop", Description: "Power a VM off and keep it (disk, snapshots) for vm_start. By default the guest is asked to shut down (ACPI) and killed after 30 s; force kills it at once, like pulling the plug. Use force for a hung guest.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in stopIn) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.Stop(ctx, in.VMID, in.Force); err != nil {
				return nil, okOut{}, err
			}
			msg := "VM stopped; vm_start boots it again"
			if in.Force {
				msg = "VM killed; vm_start boots it again"
			}
			return nil, okOut{OK: true, Message: msg}, nil
		})

	addTool(s, &mcp.Tool{Name: "vm_reset", Description: "Hard reset, like the machine's reset button: QEMU restarts the machine at once without the guest's knowledge (unwritten data is lost; the disk is kept). Works on a hung or panicked guest; a paused VM runs again afterwards. For an orderly reboot use vm_reboot.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in startIn) (*mcp.CallToolResult, lifecycleOut, error) {
			start := time.Now()
			if _, err := regexp.Compile(in.WaitFor); err != nil {
				return nil, lifecycleOut{}, fmt.Errorf("wait_for_serial: %w", err)
			}
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, lifecycleOut{}, err
			}
			var cursor int64
			if con, err := vm.Console(); err == nil {
				cursor = con.End()
			}
			if err := s.mgr.Reset(ctx, in.VMID); err != nil {
				return nil, lifecycleOut{}, err
			}
			out, err := s.bootTask(ctx, start, vm, cursor, in.bootWait, lifecycleOut{OK: true, Message: "VM reset"})
			return nil, out, err
		})

	addTool(s, &mcp.Tool{Name: "vm_reboot", Description: "Orderly reboot: asks the guest, through its guest agent, to reboot itself (services stop, disks are flushed), and returns once QEMU sees the machine reset (and, optionally, the guest is up again). Needs a running guest agent; otherwise use vm_reset.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in rebootIn) (*mcp.CallToolResult, lifecycleOut, error) {
			start := time.Now()
			if _, err := regexp.Compile(in.WaitFor); err != nil {
				return nil, lifecycleOut{}, fmt.Errorf("wait_for_serial: %w", err)
			}
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, lifecycleOut{}, err
			}
			var cursor int64
			if con, err := vm.Console(); err == nil {
				cursor = con.End()
			}
			// The shutdown alone may take minutes: all of it is the task.
			out, t, err := orTask(ctx, s, start, in.Wait, "vm_reboot", vm.ID, "Reboot of "+vmLabel(vm), func(ctx context.Context, _ *vmm.TaskRun) (lifecycleOut, error) {
				res, err := s.mgr.Reboot(ctx, in.VMID, time.Duration(capInt(in.TimeoutS, 180, 1800))*time.Second)
				if err != nil {
					return lifecycleOut{}, err
				}
				out := lifecycleOut{OK: true, Message: "guest rebooted", Event: &res.Event}
				if res.Event.Type == "shutdown" {
					out.Message = "the guest powered off instead of rebooting; vm_start boots it again"
					return out, nil
				}
				err = waitBoot(ctx, vm, cursor, in.bootWait, &out)
				return out, err
			})
			if t != nil {
				out = lifecycleOut{OK: true, Message: "still rebooting: " + followTask, Task: t}
			}
			return nil, out, err
		})

	addTool(s, &mcp.Tool{Name: "snapshot_create", Description: "Save the full VM state (RAM, CPU, devices, disk) under a name. Takes a few seconds; the guest pauses meanwhile. With gdb holding the guest stopped (a dbg_* breakpoint), the debugger stays attached and the snapshot captures that exact stop."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in snapIn) (*mcp.CallToolResult, snapOut, error) {
			note := s.detachForSnapshot(ctx, in.VMID, false)
			d, err := s.mgr.SaveSnapshot(ctx, in.VMID, in.Name, in.Overwrite)
			if err != nil {
				return nil, snapOut{}, err
			}
			return nil, snapOut{OK: true, DurationMS: d.Milliseconds(), Note: note + "UEFI variable store is not part of snapshots"}, nil
		})

	addTool(s, &mcp.Tool{Name: "snapshot_restore", Description: "Restore a snapshot in place (no reboot): the guest continues exactly from the saved instant. Use after a crash to retry quickly. A snapshot taken while gdb held the guest stopped (snapshot_create during a dbg_* stop, e.g. at a VTL1 breakpoint) restores paused at that instruction: dbg_attach and continue from there, e.g. to replay one secure call with different input."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in snapIn) (*mcp.CallToolResult, snapOut, error) {
			note := s.detachForSnapshot(ctx, in.VMID, true)
			d, err := s.mgr.LoadSnapshot(ctx, in.VMID, in.Name)
			if err != nil {
				return nil, snapOut{}, err
			}
			if vm, err := s.mgr.Get(in.VMID); err == nil {
				if at := vm.SnapshotDebugStop(in.Name); at != "" {
					note += "taken at a debugger stop (" + at + "): the guest is paused there; dbg_attach, set breakpoints, then dbg_continue; "
				}
			}
			return nil, snapOut{OK: true, DurationMS: d.Milliseconds(), Note: note}, nil
		})

	addTool(s, &mcp.Tool{Name: "snapshot_list", Description: "List snapshots of a VM.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, snapListOut, error) {
			l, err := s.mgr.Snapshots(ctx, in.VMID)
			return nil, snapListOut{Snapshots: l}, err
		})

	addTool(s, &mcp.Tool{Name: "snapshot_delete", Description: "Delete a snapshot.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in snapIn) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.DeleteSnapshot(ctx, in.VMID, in.Name); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true}, nil
		})

	addTool(s, &mcp.Tool{Name: "serial_read", Description: "Read the guest serial console (kernel log on Linux images booted with console=ttyS0). Page with cursor/next_cursor.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in serialReadIn) (*mcp.CallToolResult, serialReadOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, serialReadOut{}, err
			}
			con, err := vm.Console()
			if err != nil {
				return nil, serialReadOut{}, err
			}
			max := capInt(in.MaxBytes, 16<<10, 256<<10)
			cur := int64(-1)
			if in.Cursor != nil {
				cur = *in.Cursor
			}
			data, next, dropped, more := con.Read(cur, max)
			text := serial.Clean(string(data))
			if in.Grep != "" {
				re, err := regexp.Compile(in.Grep)
				if err != nil {
					return nil, serialReadOut{}, fmt.Errorf("grep: %w", err)
				}
				var keep []string
				for _, l := range strings.Split(text, "\n") {
					if re.MatchString(l) {
						keep = append(keep, l)
					}
				}
				text = strings.Join(keep, "\n")
			}
			start := next - int64(len(data))
			return nil, serialReadOut{Output: text, Cursor: start, NextCursor: next, More: more, Dropped: dropped}, nil
		})

	addTool(s, &mcp.Tool{Name: "serial_send", Description: "Type text on the serial console and optionally wait for a regex in the output that follows. Works without network or guest agent (e.g. log in, run commands, interact with a debugger prompt)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in serialSendIn) (*mcp.CallToolResult, serialSendOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, serialSendOut{}, err
			}
			con, err := vm.Console()
			if err != nil {
				return nil, serialSendOut{}, err
			}
			var re *regexp.Regexp
			if in.Expect != "" {
				if re, err = regexp.Compile(in.Expect); err != nil {
					return nil, serialSendOut{}, fmt.Errorf("expect: %w", err)
				}
			}
			cur := con.End()
			text := in.Text
			if in.Newline == nil || *in.Newline {
				text += "\n"
			}
			if text != "" {
				if err := con.Write([]byte(text)); err != nil {
					return nil, serialSendOut{}, err
				}
			}
			if re == nil {
				return nil, serialSendOut{NextCursor: con.End()}, nil
			}
			wctx, cancel := context.WithTimeout(ctx, time.Duration(capInt(in.Timeout, 30, 600))*time.Second)
			defer cancel()
			got, next, werr := con.WaitFor(wctx, cur, re)
			out := serialSendOut{Output: tail(got, capInt(in.MaxBytes, 16<<10, 256<<10)), Matched: werr == nil, TimedOut: werr != nil, NextCursor: next}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "guest_exec", Description: "Run a command in the guest through the QEMU guest agent (no network needed) and return exit code, stdout and stderr. A command that outlives timeout_s keeps running in the guest; for long ones (or a client that gives up on long calls) use background=true. Requires qemu-guest-agent in the image."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, any, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, nil, err
			}
			path, args := in.Path, in.Args
			if in.Shell != "" {
				if vm.OS == "windows" {
					path, args = "cmd.exe", []string{"/c", in.Shell}
				} else {
					path, args = "/bin/sh", []string{"-c", in.Shell}
				}
			}
			if path == "" {
				return nil, nil, fmt.Errorf("give shell or path")
			}
			if in.Background {
				title := in.Shell
				if title == "" {
					title = strings.Join(append([]string{path}, args...), " ")
				}
				t, err := s.mgr.ExecTask(ctx, in.VMID, vmm.ExecOptions{Path: path, Args: args, Stdin: []byte(in.Stdin), Title: title,
					Timeout: time.Duration(capInt(in.Timeout, 3600, 86400)) * time.Second, MaxBytes: capInt(in.MaxBytes, 32<<10, 1<<20)})
				if err != nil {
					return nil, nil, fmt.Errorf("guest agent: %w (is qemu-guest-agent installed and running in the guest?)", err)
				}
				return nil, t, nil
			}
			ectx, cancel := context.WithTimeout(ctx, time.Duration(capInt(in.Timeout, 60, 1800))*time.Second)
			defer cancel()
			res, err := vm.QGA().Exec(ectx, path, args, []byte(in.Stdin), capInt(in.MaxBytes, 32<<10, 1<<20))
			if err != nil {
				return nil, nil, fmt.Errorf("guest agent: %w (is qemu-guest-agent installed and running in the guest?)", err)
			}
			return nil, res, nil
		})

	addTool(s, &mcp.Tool{Name: "guest_file_read", Description: "Read a file, or a part of it, from the guest via the guest agent. For big or binary files, guest_file_pull keeps a copy on the host.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in fileReadIn) (*mcp.CallToolResult, fileReadOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, fileReadOut{}, err
			}
			data, eof, err := vm.QGA().ReadFile(ctx, in.Path, in.Offset, capInt(in.MaxBytes, 64<<10, 1<<20))
			if err != nil {
				return nil, fileReadOut{}, err
			}
			out := fileReadOut{Bytes: len(data), EOF: eof, Encoding: "utf8", Content: string(data)}
			if !utf8.Valid(data) {
				out.Encoding, out.Content = "base64", base64.StdEncoding.EncodeToString(data)
			}
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "guest_file_write", Description: "Write a file in the guest via the guest agent (creates or truncates)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in fileWriteIn) (*mcp.CallToolResult, okOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, okOut{}, err
			}
			data := []byte(in.Content)
			if in.Encoding == "base64" {
				if data, err = base64.StdEncoding.DecodeString(in.Content); err != nil {
					return nil, okOut{}, err
				}
			}
			if err := vm.QGA().WriteFile(ctx, in.Path, data); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true, Message: fmt.Sprintf("%d bytes written", len(data))}, nil
		})

	addTool(s, &mcp.Tool{Name: "screen_capture", Description: "Screenshot of the VM display as PNG (useful for BSODs, firmware screens and GUI-only states). Of a Windows blue screen, the stop code and its parameters too, as text.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, any, error) {
			png, err := s.mgr.Screenshot(ctx, in.VMID)
			if err != nil {
				return nil, nil, err
			}
			res := &mcp.CallToolResult{Content: []mcp.Content{&mcp.ImageContent{Data: png, MIMEType: "image/png"}}}
			switch bc, err := s.mgr.StopCode(ctx, in.VMID, png); {
			case err != nil:
				res.Content = append(res.Content, &mcp.TextContent{Text: "the screen is mostly one colour, as a blue screen is; no stop code read: " + err.Error()})
			case bc != nil:
				res.Content = append(res.Content, &mcp.TextContent{Text: "Windows stop code: " + bc.String()})
			}
			return res, nil, nil
		})

	addTool(s, &mcp.Tool{Name: "events_wait", Description: "Return VM events (crashes detected on the serial console or via pvpanic, lifecycle changes, snapshots) newer than after_seq, optionally waiting up to timeout_s for one to arrive. Crash events carry serial_cursor for serial_read.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in eventsIn) (*mcp.CallToolResult, eventsOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, eventsOut{}, err
			}
			var evs []events.Event
			if in.Timeout > 0 {
				wctx, cancel := context.WithTimeout(ctx, time.Duration(capInt(in.Timeout, 0, 1800))*time.Second)
				evs = vm.Events.Wait(wctx, in.After, in.Types)
				cancel()
			} else {
				evs = vm.Events.Since(in.After, in.Types)
			}
			if evs == nil {
				evs = []events.Event{}
			}
			return nil, eventsOut{Events: evs, LastSeq: vm.Events.Last()}, nil
		})

	addTool(s, &mcp.Tool{Name: "image_create_from_vm", Description: "Power off a prepared VM and save its disk (base image + changes) as a new standalone base image. Snapshots are not carried over. The VM stays stopped; destroy it afterwards."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in commitIn) (*mcp.CallToolResult, commitOut, error) {
			img, err := s.mgr.CommitImage(ctx, in.VMID, vmm.CommitOptions{Name: in.Name, Description: in.Description, Stealth: in.Stealth, Agent: in.Agent})
			if err != nil {
				return nil, commitOut{}, err
			}
			return nil, commitOut{Image: *img, Note: "VM " + in.VMID + " is powered off; call vm_destroy when done"}, nil
		})

	addTool(s, &mcp.Tool{Name: "build_linux_kernel", Description: "Build a Linux kernel from a host source tree in a container (incremental across builds of the same tree). Returns a build_id; boot it with vm_create kernel=<build_id>."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in kernelBuildIn) (*mcp.CallToolResult, *build.Status, error) {
			st, err := s.bld.StartKernel(ctx, build.KernelOptions{Src: in.Src, Preset: in.Preset, Config: in.Config, Reconfigure: in.Reconfigure, Jobs: in.Jobs})
			if err != nil {
				return nil, nil, err
			}
			return s.waitBuild(ctx, st.ID, in.WaitSecs, 0, 40)
		})

	addTool(s, &mcp.Tool{Name: "build_linux_module", Description: "Build an out-of-tree kernel module against a kernel build. Artifacts (*.ko) can be copied into a VM with guest_file_push."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in moduleBuildIn) (*mcp.CallToolResult, *build.Status, error) {
			st, err := s.bld.StartModule(ctx, build.ModuleOptions{Src: in.Src, Kernel: in.Kernel})
			if err != nil {
				return nil, nil, err
			}
			return s.waitBuild(ctx, st.ID, in.WaitSecs, 120, 40)
		})

	addTool(s, &mcp.Tool{Name: "build_qemu", Description: "Build QEMU (qemu-system-x86_64) for VMs, to change the emulator itself: a device model to exercise a driver, a fix, instrumentation. Builds src (a QEMU source tree in a workspace) or, without src, the QEMU version qfa ships; qfa's own patches apply first, then the *.patch files of the patches directories. Incremental per source. vm_create qemu_build=<build_id> runs a VM on it. Same configuration as qfa's VM image (KVM, VNC, slirp, TPM, ...), so it drops in. Asynchronous: waits up to wait_s, then build_status."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qemuBuildIn) (*mcp.CallToolResult, *build.Status, error) {
			st, err := s.bld.StartQemu(ctx, build.QemuOptions{Src: in.Src, Patches: in.Patches, NoQfaPatches: in.NoQfaPatches, Reconfigure: in.Reconfigure})
			if err != nil {
				return nil, nil, err
			}
			return s.waitBuild(ctx, st.ID, in.WaitSecs, 600, 40)
		})

	addTool(s, &mcp.Tool{Name: "build_status", Description: "Status of a build, optionally waiting for it to finish. Includes the tail of the build log (and earlier error lines when it failed).", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, in buildStatusIn) (*mcp.CallToolResult, *build.Status, error) {
			return s.waitBuild(ctx, in.BuildID, in.WaitSecs, 0, capInt(in.LogLines, 40, 400))
		})

	addTool(s, &mcp.Tool{Name: "build_list", Description: "List kernel and module builds, newest first.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, buildListOut, error) {
			return nil, buildListOut{Builds: s.bld.List()}, nil
		})

	addTool(s, &mcp.Tool{Name: "guest_file_push", Description: "Copy a build artifact (e.g. a .ko) into the guest via the guest agent."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in pushIn) (*mcp.CallToolResult, okOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, okOut{}, err
			}
			st, err := s.bld.Get(in.BuildID)
			if err != nil {
				return nil, okOut{}, err
			}
			path, ok := st.Artifacts[in.File]
			if !ok {
				return nil, okOut{}, fmt.Errorf("build %s has no artifact %q", in.BuildID, in.File)
			}
			fi, err := os.Stat(path)
			if err != nil {
				return nil, okOut{}, err
			}
			if fi.Size() > 64<<20 {
				return nil, okOut{}, fmt.Errorf("artifact is %d bytes; guest_file_push is limited to 64 MiB", fi.Size())
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, okOut{}, err
			}
			if err := vm.QGA().WriteFile(ctx, in.Dest, data); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true, Message: fmt.Sprintf("%d bytes written to %s", len(data), in.Dest)}, nil
		})

	addTool(s, &mcp.Tool{Name: "qmp_command", Description: "Escape hatch: run a raw QMP command against the VM's QEMU (e.g. stop, cont, system_reset, dump-guest-memory, human-monitor-command with {\"command-line\":\"info registers\"})."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in qmpIn) (*mcp.CallToolResult, qmpOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, qmpOut{}, err
			}
			q, err := vm.QMP()
			if err != nil {
				return nil, qmpOut{}, err
			}
			var args any
			if len(in.Arguments) > 0 {
				args = in.Arguments
			}
			raw, err := q.ExecuteRaw(ctx, in.Command, args)
			if err != nil {
				return nil, qmpOut{}, err
			}
			if len(raw) > 256<<10 {
				return nil, qmpOut{}, fmt.Errorf("QMP reply too large (%d bytes)", len(raw))
			}
			var ret any
			if err := json.Unmarshal(raw, &ret); err != nil {
				return nil, qmpOut{}, err
			}
			return nil, qmpOut{Return: ret}, nil
		})
}

// detachForSnapshot detaches a debugger before snapshot operations: gdb's
// view of the guest would be stale after a restore.
func (s *Server) detachForSnapshot(ctx context.Context, id string, restore bool) string {
	vm, err := s.mgr.Get(id)
	if err != nil {
		return ""
	}
	note := ""
	if !restore && vm.DebugStopped() {
		// QEMU saves a guest gdb holds stopped without resuming it: gdb
		// stays in sync, and the snapshot restores paused at that stop.
		return "debugger stays attached; the snapshot restores paused at this stop (dbg_attach there); "
	}
	if vm.Debugging() {
		_ = s.mgr.DebugDetach(ctx, id)
		note = "debugger was detached (call dbg_attach or dbg_user again; breakpoints must be set again); "
	}
	// A restore replaces the target's half of the kdcom session; kd would be
	// out of sync. Saving a snapshot with kd attached is fine.
	if restore && s.mgr.KDDrop(ctx, id) {
		note += "kd was detached (call kd_attach again; breakpoints must be set again); "
	}
	if restore && s.mgr.KDDrop(ctx, id+vmm.HypervisorSuffix) {
		note += "the hypervisor's kd was detached (kd_attach target=hypervisor again); "
	}
	return note
}

func (s *Server) waitBuild(ctx context.Context, id string, waitSecs, def, logLines int) (*mcp.CallToolResult, *build.Status, error) {
	wctx, cancel := context.WithTimeout(ctx, time.Duration(capInt(waitSecs, def, 1800))*time.Second)
	defer cancel()
	st, err := s.bld.Wait(wctx, id, logLines)
	return nil, st, err
}

func ptr[T any](v T) *T { return &v }

func tail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "…" + s[len(s)-max:]
}

type vmForkIn struct {
	VMID  string   `json:"vm_id" jsonschema:"VM to fork"`
	Count int      `json:"count,omitempty" jsonschema:"number of clones, 1-8 (default 1)"`
	Names []string `json:"names,omitempty" jsonschema:"optional names, one per clone"`
	Start *bool    `json:"start,omitempty" jsonschema:"resume the clones (default true); false leaves them paused at the fork point"`
}

func (s *Server) registerFork() {
	addTool(s, &mcp.Tool{Name: "vm_fork", Description: "Clone a VM's current state (RAM, devices, CPU, disk) into 1-8 new VMs that continue from the same instant, to try hypotheses or parameters in parallel instead of restoring one VM in series. The source is paused only while its state is captured (seconds) and then continues as before. Clones share the disk copy-on-write, start without snapshots (take one) and are independent VMs (vm_destroy each). To fork from a snapshot, snapshot_restore it on the source first. Not for VMs with hv_syndbg or with kd attached."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmForkIn) (*mcp.CallToolResult, *vmm.ForkResult, error) {
			start := in.Start == nil || *in.Start
			if in.Count == 0 {
				in.Count = 1
			}
			res, err := s.mgr.Fork(ctx, in.VMID, vmm.ForkOptions{Count: in.Count, Names: in.Names, Start: start})
			return nil, res, err
		})
}
