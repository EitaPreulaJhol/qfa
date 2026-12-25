// Package vmm manages the lifecycle of qfa VMs: each VM is a qemus
// container (or, on macOS, a QEMU process: runtime.go) whose QMP, serial, guest-agent and gdb sockets live in a
// per-VM directory that qfa-server reads directly.
package vmm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"qfa/internal/auth"
	"qfa/internal/dockerapi"
	"qfa/internal/events"
	"qfa/internal/native"
	"qfa/internal/qga"
	"qfa/internal/qmp"
	"qfa/internal/serial"
	"qfa/internal/symcache"
)

const (
	labelVM       = "qfa.vm"
	labelImage    = "qfa.image"
	runInGuest    = "/run/qfa" // where the sockets live inside the VM container
	serialBufSize = 4 << 20
)

// Config configures a Manager.
type Config struct {
	// Root is the data directory. It must be the same absolute path on the
	// Docker host and inside the qfa-server container, because VM
	// containers bind-mount subdirectories of it.
	Root string
	// QemuImage is the default container image for VMs.
	QemuImage string
	// BuildImage has the binutils that a host without them (macOS) needs.
	BuildImage string
	// Runtime runs the VMs. Native, when set, is the host's QEMU, and
	// Runtime a native.Runtime: VMs are processes, not containers.
	Runtime Runtime
	Native  *native.QEMU
	Log     *slog.Logger
	// SymCache serves symbols to kd in debugger VMs (nil: kd uses
	// Microsoft's symbol server directly).
	SymCache *symcache.Cache
	// Debuginfod servers for the symbols of distributions' kernels (none:
	// those of the distributions; "off": fetch nothing).
	Debuginfod []string
	// Limits bound the VMs' resources and lifetime.
	Limits Limits
}

// Image is a base disk VMs boot from (Root/images/<name>.qcow2 plus an
// optional <name>.json with metadata).
type Image struct {
	Name           string            `json:"name"`
	OS             string            `json:"os"`
	Description    string            `json:"description,omitempty"`
	ContainerImage string            `json:"container_image,omitempty"`
	BootMode       string            `json:"boot_mode,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	// KernelRoot is the root= used when booting a custom kernel directly
	// (default /dev/sda1).
	KernelRoot  string `json:"kernel_root,omitempty"`
	Parent      string `json:"parent,omitempty"`
	File        string `json:"file"`
	VirtualSize int64  `json:"virtual_size_bytes"`
	// Stealth images (no virtio drivers, the guest agent renamed) make
	// stealth VMs only.
	Stealth bool `json:"stealth,omitempty"`
	// Agent is the guest agent's channel: "" (virtio-serial) or
	// "isa-serial" (COM1, so a VM needs no virtio device).
	Agent string `json:"agent,omitempty"`
	// CloudInit: a cloud image, whose first boot cloud-init configures
	// (vm_cloudinit); images imported by URL are.
	CloudInit bool `json:"cloud_init,omitempty"`
	// Owner: the user who made the image (access control on); only the
	// owner and admins change or delete it. None: admins only.
	Owner string `json:"owner,omitempty"`
}

// Meta is the persisted description of a VM.
type Meta struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// Owner: the user who made the VM (access control on); Shares: other
	// users and what they may do on it (operator or viewer). vm_access.
	Owner         string            `json:"owner,omitempty"`
	Shares        map[string]string `json:"shares,omitempty"`
	Image         string            `json:"image"`
	OS            string            `json:"os"`
	ContainerID   string            `json:"container_id"`
	ContainerName string            `json:"container_name"`
	RAM           string            `json:"ram"`
	CPUs          int               `json:"cpus"`
	Network       string            `json:"network"`
	DiskGiB       int               `json:"disk_gib"`
	Kernel        string            `json:"kernel_build,omitempty"`
	KernelAppend  string            `json:"kernel_append,omitempty"`
	QemuBuild     string            `json:"qemu_build,omitempty"`
	// Runtime: "native" for a QEMU process of the host (runtime.go), ""
	// for a container. Accel: its accelerator (hvf, kvm, tcg).
	Runtime      string `json:"runtime,omitempty"`
	Accel        string `json:"accel,omitempty"`
	HotplugPorts int    `json:"hotplug_ports,omitempty"`
	NoHyperV     bool   `json:"no_hyperv,omitempty"`
	HvSyndbg     bool   `json:"hv_syndbg,omitempty"`
	VBS          bool   `json:"vbs,omitempty"`
	// Stealth: the VM hides that it is one (stealth.go); CPU: the CPU
	// profile it presents ("" = the host's CPU).
	Stealth bool   `json:"stealth,omitempty"`
	CPU     string `json:"cpu,omitempty"`
	// SecureBoot: Secure Boot enforced (stealth VMs).
	SecureBoot bool `json:"secure_boot,omitempty"`
	// Agent is the guest agent's channel, from the image ("isa-serial").
	Agent   string `json:"agent,omitempty"`
	Profile string `json:"profile,omitempty"`
	ForkOf  string `json:"fork_of,omitempty"`
	// MACOf is the VM id the NIC MACs derive from: a clone keeps its
	// source's, since QEMU refuses to load device state whose PCI config
	// (e1000e's serial number comes from the MAC) differs.
	MACOf string `json:"mac_of,omitempty"`
	// ISO: the VM boots an installation ISO (Root/isos) onto a blank disk
	// (CreateOptions.ISO); Install, Deploy: its install options and what
	// becomes of it.
	ISO     string          `json:"iso,omitempty"`
	Install *InstallOptions `json:"install,omitempty"`
	Deploy  *Deploy         `json:"deploy,omitempty"`
	// Disks and CDROM: extra disks and a CD drive (hardware.go).
	Disks []Disk `json:"disks,omitempty"`
	CDROM *CDROM `json:"cdrom,omitempty"`
	// Ports, Firewall: forwarded ports and the firewall (firewall.go);
	// NetHook: the container runs qfa's network script (netScript), so its
	// firewall changes while it runs.
	Ports    []PortMap `json:"ports,omitempty"`
	Firewall *Firewall `json:"firewall,omitempty"`
	NetHook  bool      `json:"net_hook,omitempty"`
	// CloudInit: the first-boot configuration of a cloud image (cloudinit.go).
	CloudInit *CloudInit `json:"cloud_init,omitempty"`
	// Options (vmadmin.go): notes and tags for people, Autostart (qfa
	// starts the VM when it starts), Protected (no destroy, by hand or
	// by expiry).
	Notes     string   `json:"notes,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	Autostart bool     `json:"autostart,omitempty"`
	Protected bool     `json:"protected,omitempty"`
	// Backup: the VM's backup schedule (backup.go).
	Backup *BackupSchedule `json:"backup_schedule,omitempty"`
	// EventRules: what qfa does on the VM's events (rules.go).
	EventRules []Rule `json:"event_rules,omitempty"`
	// BaseImage: the description of the VM's image when the image itself
	// is gone (a VM restored from a backup: its disks do not need it).
	BaseImage *Image `json:"base_image,omitempty"`
	// RR is "record" or "replay" for deterministic record/replay VMs.
	RR        string    `json:"rr,omitempty"`
	ReplayOf  string    `json:"replay_of,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt: past it the VM is stopped, and destroyed after the grace
	// period (Limits.TTLGrace), unless Pinned.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Pinned    bool       `json:"pinned,omitempty"`
}

// VM is a running (or recovered) VM.
type VM struct {
	Meta
	Events *events.Log

	dir     string
	mu      sync.Mutex
	qmp     *qmp.Client
	console *serial.Console
	qga     *qga.Client
	dbg     *Debugger
	traceMu sync.Mutex    // win_trace: one at a time
	userDbg bool          // dbg_user's port is in use
	cdb     *cdb          // dbg_user on Windows
	sk      *SecureKernel // where winload put securekernel.exe (seen by kd)
	kd      *KD
	hvkd    *KD // the hypervisor's debugger (kd target=hypervisor)
	// kdHelper is where qfa-winhelper.exe was last installed, when this VM
	// serves as a debugger VM.
	kdHelper string
	log      *slog.Logger
	// lifecycle serializes Start, Stop and Destroy of this VM.
	lifecycle sync.Mutex
	// expiredStop: the janitor stopped this VM when it expired.
	expiredStop bool
	// links: NICs whose cable SetLink pulled (name -> down), until the
	// next boot.
	links map[string]bool
	// ruleCursor: the last event the rules have seen; ruleBusy: one runs.
	ruleCursor int64
	ruleBusy   bool
}

// Manager owns all VMs.
type Manager struct {
	cfg Config
	mu  sync.Mutex
	vms map[string]*VM
	// creating holds the IDs of VMs being created: their directories exist
	// before they are listed, and must not look like leftovers.
	creating map[string]bool
	// sigs counts crash signatures (crash_report).
	sigs sigBook
	// reserved holds the resources of VMs being created or started.
	reserved map[string]reservation
	// imgMu serializes changes to the images directory (images.go).
	imgMu sync.Mutex
	// store: the last Storage measurement.
	storeMu     sync.Mutex
	debuginfoMu sync.Mutex // one kernel's symbols at a time
	store       *Storage
	// tasks: long operations (tasks.go); metrics: usage history
	// (metrics.go); backupSem: one backup or restore at a time.
	tasks     taskBook
	metrics   metricBook
	backupSem chan struct{}
	// imports: a semaphore per catalog image being downloaded; ports: host
	// ports picked for VMs being created (catalog.go).
	imports sync.Map
	ports   sync.Map
}

// New returns a Manager. Call Recover to reattach to VMs that survived a
// server restart.
func New(cfg Config) (*Manager, error) {
	if !filepath.IsAbs(cfg.Root) {
		return nil, fmt.Errorf("vmm: root %q must be absolute", cfg.Root)
	}
	for _, d := range []string{"images", "vms", "artifacts/kernels", "build"} {
		if err := os.MkdirAll(filepath.Join(cfg.Root, d), 0o755); err != nil {
			return nil, err
		}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Native != nil {
		// Processes of the host: disks name their base image by its path.
	} else if err := ensureBaseLink(cfg.Root); err != nil {
		cfg.Log.Warn("cannot link /base to the images dir; image_create_from_vm will not work", "err", err)
	}
	return &Manager{cfg: cfg, vms: map[string]*VM{}, creating: map[string]bool{}, reserved: map[string]reservation{}, backupSem: make(chan struct{}, 1)}, nil
}

var idRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

func newID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------- images

var imageNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Images lists the base images available.
func (m *Manager) Images(ctx context.Context) ([]Image, error) {
	files, err := filepath.Glob(filepath.Join(m.cfg.Root, "images", "*.qcow2"))
	if err != nil {
		return nil, err
	}
	var out []Image
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".qcow2")
		img, err := m.image(ctx, name)
		if err != nil {
			m.cfg.Log.Warn("skipping image", "file", f, "err", err)
			continue
		}
		out = append(out, *img)
	}
	return out, nil
}

func (m *Manager) image(ctx context.Context, name string) (*Image, error) {
	if !imageNameRe.MatchString(name) {
		return nil, fmt.Errorf("invalid image name %q", name)
	}
	file := filepath.Join(m.cfg.Root, "images", name+".qcow2")
	if _, err := os.Stat(file); err != nil {
		return nil, fmt.Errorf("image %q not found (expected %s)", name, file)
	}
	img := &Image{Name: name, OS: "linux", File: name + ".qcow2"}
	if b, err := os.ReadFile(filepath.Join(m.cfg.Root, "images", name+".json")); err == nil {
		if err := json.Unmarshal(b, img); err != nil {
			return nil, fmt.Errorf("image %q metadata: %w", name, err)
		}
		img.Name, img.File = name, name+".qcow2"
	}
	out, err := exec.CommandContext(ctx, "qemu-img", "info", "-U", "--output=json", file).Output()
	if err != nil {
		return nil, fmt.Errorf("qemu-img info %s: %w", file, err)
	}
	var info struct {
		VirtualSize int64 `json:"virtual-size"`
	}
	if err := json.Unmarshal(out, &info); err != nil {
		return nil, err
	}
	img.VirtualSize = info.VirtualSize
	return img, nil
}

// ---------------------------------------------------------------- lifecycle

// CreateOptions describes a new VM.
type CreateOptions struct {
	// Owner: the VM's owner (default: the signed-in user of ctx).
	Owner   string
	Image   string
	Name    string
	RAM     string // e.g. "4G"
	CPUs    int
	Network string // "none" (default), "nat" or "isolated" (internet only)
	DiskGiB int    // 0 = size of the base image
	// Kernel boots a kernel built by build_linux_kernel directly (QEMU
	// -kernel), using the image's disk as root filesystem.
	Kernel       string
	KernelAppend string // extra kernel command line
	// NoHyperV disables the Hyper-V enlightenments of Windows guests.
	// Needed for KDNET: with them Windows picks the hypervisor's synthetic
	// debug transport, which QEMU does not provide.
	NoHyperV bool
	// HvSyndbg adds QEMU's Hyper-V synthetic debugger (KDNET transport
	// "syndbg"). QEMU marks it non-migratable: such a VM cannot snapshot.
	HvSyndbg bool
	// VBS exposes VT-x to a Windows guest (nested virtualization), so it
	// can run its own hypervisor: Virtualization-Based Security, the Secure
	// Kernel (VTL1), HVCI, Credential Guard. Slower guest.
	VBS bool
	// Stealth hides the signs of virtualization (stealth.go); implies
	// NoHyperV for Windows.
	Stealth bool
	// CPU is a CPU profile (CPUProfiles) the VM presents instead of the
	// host's CPU.
	CPU string
	// SecureBoot (stealth VMs): UEFI Secure Boot enforced, with the OEM's
	// PK and Microsoft's keys. nil: on for Windows, off for Linux (the keys
	// are enrolled either way).
	SecureBoot *bool
	// Profile records the profile the VM was made from.
	Profile string
	// Record runs the VM in deterministic record mode (TCG + icount; Linux
	// guests booting a qfa kernel build): vm_replay then re-executes the
	// recorded run, with reverse debugging. Much slower than KVM.
	Record bool
	// QemuBuild runs the VM on a QEMU built by build_qemu instead of the
	// container image's.
	QemuBuild string
	// Accel "tcg" emulates the VM's CPU although the host could accelerate
	// it (native runtime only): slow, but gdb can step and break, which HVF
	// does not support on x86.
	Accel string
	// HotplugPorts is the number of spare PCIe root ports for device_add:
	// 0 = the default (4), -1 = none (clones of VMs made before them).
	HotplugPorts int
	// TTL is the VM's lifetime (0: the default, Limits.DefaultTTL;
	// negative: none). Pinned VMs never expire.
	TTL    time.Duration
	Pinned bool

	// ISO boots the VM from an installation ISO (Root/isos/<ISO>) onto a
	// blank disk instead of an image's (iso.go): Image is then empty.
	// Windows ISOs install unattended (dockurr/windows), others through
	// the VM's display.
	ISO     string
	Install InstallOptions
	// Deploy, for an ISO VM: what to make of it once installed (an image,
	// and a VM of it).
	Deploy *Deploy
	// Disks and CDROM: extra disks and a CD drive (hardware.go).
	Disks []Disk
	CDROM *CDROM
	// Ports and Firewall (firewall.go); CloudInit (cloudinit.go).
	Ports     []PortMap
	Firewall  *Firewall
	CloudInit *CloudInit

	kernelCmdline string      // full kernel command line (clones repeat their source's)
	macOf         string      // the VM id NIC MACs and the stealth identity derive from (Reconfigure)
	fork          *forkSpec   // set by Fork
	clone         *cloneSpec  // set by Clone and Restore
	baseImage     *Image      // Restore: the image's description, the image being gone
	replay        *replaySpec // set by Replay
}

var kernelBuildRe = regexp.MustCompile(`^[0-9a-f]{8}$`)

// writeKernelConfig writes a QEMU -readconfig file selecting a direct
// kernel boot. qemus word-splits ARGUMENTS, so a spaced -append cannot be
// passed there; a [machine] section in a config file can.
func (m *Manager) writeKernelConfig(dir string, img *Image, o CreateOptions) (string, error) {
	if !kernelBuildRe.MatchString(o.Kernel) {
		return "", fmt.Errorf("invalid kernel build id %q", o.Kernel)
	}
	kdir := filepath.Join(m.cfg.Root, "artifacts", "kernels", o.Kernel)
	bz := "/artifacts/kernels/" + o.Kernel + "/bzImage"
	if m.cfg.Native != nil {
		bz = filepath.Join(kdir, "bzImage")
	}
	if _, err := os.Stat(filepath.Join(kdir, "bzImage")); err != nil {
		return "", fmt.Errorf("kernel build %s has no bzImage (did the build succeed?)", o.Kernel)
	}
	root := img.KernelRoot
	if root == "" {
		root = "/dev/sda1"
	}
	app := "console=ttyS0,115200 root=" + root + " rw nokaslr"
	if o.KernelAppend != "" {
		app += " " + o.KernelAppend
	}
	if o.kernelCmdline != "" {
		app = o.kernelCmdline
	}
	if strings.ContainsAny(app, "\"\n\\") {
		return "", fmt.Errorf("kernel_append must not contain quotes, backslashes or newlines")
	}
	cfg := fmt.Sprintf("[machine]\n  kernel = \"%s\"\n  append = \"%s\"\n", bz, app)
	if err := os.WriteFile(filepath.Join(dir, "run", "kernel.cfg"), []byte(cfg), 0o644); err != nil {
		return "", err
	}
	return app, nil
}

// Create provisions a copy-on-write overlay of the image, starts the VM
// container and waits until QMP answers.
// createPlan is what Create derives from its options and the image: the
// CPU profile and topology, the stealth identity, the record/replay mode.
type createPlan struct {
	cpu            *CPUProfile
	cores, threads int
	rrMode         string
	ident          identity
	macOf          string
}

// plan validates o against img and fills in its defaults (RAM, CPUs,
// network, disk size, CPU profile) for the VM id.
func (m *Manager) plan(img *Image, o *CreateOptions, id string) (*createPlan, error) {
	ramGiven, cpusGiven := o.RAM != "", o.CPUs > 0
	if img.Stealth {
		o.Stealth = true
	}
	if o.RAM == "" {
		o.RAM = "4G"
	}
	if o.CPUs <= 0 {
		o.CPUs = 2
		if o.VBS && m.accelOf(*o) == "tcg" {
			o.CPUs = 1
		}
	}
	switch o.Network {
	case "":
		o.Network = "none"
	case "none", "nat", "isolated":
	default:
		return nil, fmt.Errorf("network must be \"none\", \"nat\" or \"isolated\"")
	}
	if err := m.nativeCheck(img, o); err != nil {
		return nil, err
	}
	if o.VBS && img.OS != "windows" {
		return nil, errors.New("vbs needs a Windows image")
	}
	if o.SecureBoot != nil && !o.Stealth && !img.Stealth {
		return nil, errors.New("secure_boot is for stealth VMs (qfa's OVMF and its keys)")
	}
	if o.Stealth {
		if o.HvSyndbg {
			return nil, errors.New("stealth hides the hypervisor: it cannot have hv_syndbg")
		}
		o.NoHyperV = img.OS == "windows"
	}
	if o.HvSyndbg && (img.OS != "windows" || o.NoHyperV) {
		return nil, fmt.Errorf("hv_syndbg needs a Windows image and the Hyper-V enlightenments (not no_hyperv)")
	}
	if o.Stealth && o.CPU == "" && o.replay == nil && !o.Record {
		// A stealth VM presents a real part, by default one at the
		// host's clock (the guest measures the TSC).
		if p := autoProfile(hostCPU()); p != nil {
			o.CPU = p.Name
		}
	}
	cpu, err := cpuProfile(o.CPU)
	if err != nil {
		return nil, err
	}
	var cores, threads int
	if cpu != nil {
		// The part's cores and threads (all of them unless cpus says).
		asked := 0
		if cpusGiven {
			asked = o.CPUs
		}
		o.CPUs, cores, threads = topology(cpu, asked, hostCPU().threads)
	}
	rrMode := ""
	switch {
	case o.replay != nil:
		rrMode = "replay"
	case o.Record:
		rrMode = "record"
	}
	if rrMode != "" {
		o.CPUs = 1
		if img.OS == "windows" || o.Kernel == "" {
			return nil, errors.New("record/replay needs a Linux image booting a qfa kernel build (kernel)")
		}
		if o.Network != "none" {
			return nil, errors.New("record/replay VMs have no network")
		}
		if o.Stealth || cpu != nil {
			return nil, errors.New("record/replay VMs run on TCG: no stealth or cpu profile")
		}
	}
	askedGiB := o.DiskGiB
	baseGiB := int((img.VirtualSize + (1<<30 - 1)) >> 30)
	if o.DiskGiB < baseGiB {
		o.DiskGiB = baseGiB
	}

	macOf := o.macOf
	if o.fork != nil {
		macOf = o.fork.macOf
	}
	var ident identity
	if o.Stealth {
		p := cpu
		if p == nil {
			p = hostProfile(hostCPU())
		}
		ident = newIdentity(firstNonEmpty(macOf, id), p, max(cores, o.CPUs/2), int((img.VirtualSize+999_999_999)/1_000_000_000))
		if askedGiB == 0 && o.fork == nil {
			// The disk has the capacity its model claims (sparse: free).
			o.DiskGiB = max(ident.diskGiB(), baseGiB)
		}
		if !ramGiven && o.fork == nil {
			o.RAM = ident.ramDefault()
		}
	}
	return &createPlan{cpu: cpu, cores: cores, threads: threads, rrMode: rrMode, ident: ident, macOf: macOf}, nil
}

// containerSpec builds the VM container's configuration (environment,
// run-dir files, mounts) for a planned VM whose directory is dir.
func (m *Manager) containerSpec(ctx context.Context, id, dir string, img *Image, o CreateOptions, p *createPlan) (spec dockerapi.ContainerSpec, secureBoot bool, appendLine string, err error) {
	if m.cfg.Native != nil {
		o.macOf = p.macOf
		spec, appendLine, err = m.nativeSpec(ctx, id, dir, img, o)
		return spec, false, appendLine, err
	}
	cpu, cores, threads, rrMode, ident, macOf := p.cpu, p.cores, p.threads, p.rrMode, p.ident, p.macOf
	env := map[string]string{
		"BOOT":      "none",
		"DISK_FMT":  "qcow2",
		"DISK_SIZE": fmt.Sprintf("%dG", o.DiskGiB),
		"RAM_SIZE":  o.RAM,
		"CPU_CORES": fmt.Sprint(o.CPUs),
		"CPU_MODEL": "host", // without migratable=no, so snapshots work
		"CPU_FLAGS": "-invtsc",
		"QMP":       runInGuest + "/qmp.sock",
		"QGA":       runInGuest + "/qga.sock",
		// The display: qemux's own (VNC + its web page inside the
		// container) is off, the VGA stays, and QEMU serves VNC on unix
		// sockets in the run dir: plain RFB (vnc.sock, for a VNC client)
		// and a WebSocket (vnc-ws.sock) that the web UI proxies to noVNC.
		"DISPLAY": "disabled",
		"SERIAL":  "unix:" + runInGuest + "/serial.sock,server=on,wait=off",
		"ARGUMENTS": "-gdb unix:" + runInGuest + "/gdb.sock,server=on,wait=off -device pvpanic -action panic=pause" +
			" -vnc unix:" + runInGuest + "/vnc.sock,websocket=unix:" + runInGuest + "/" + vncSocket,
	}
	var entry []string
	switch o.Network {
	case "none":
		env["NETWORK"] = "N"
	default:
		// On "isolated" the container's firewall cuts the guest off from
		// the host and private networks before qemux sets up the guest's
		// NAT; on every network it runs the VM's firewall.
		entry = netEntrypoint(o.Network == "isolated")
		if _, err := writeFirewall(dir, o.Firewall); err != nil {
			return spec, false, "", fmt.Errorf("firewall: %w", err)
		}
	}
	if o.HotplugPorts == 0 {
		o.HotplugPorts = 4
	}
	// Spare PCIe root ports (the q35 root bus has no hotplug) in slot
	// 0x1c, which qemux's devices and QEMU's automatic addresses leave
	// free; a stealth VM's NICs get the next two (stealth.go, lanPortID).
	// Before qemux's own devices (QFA_EARLY_ARGS), which the NIC is.
	nhp := min(max(o.HotplugPorts, 0), 8)
	var ports []string
	if o.Stealth {
		nhp = min(nhp, 6)
	}
	for i := 0; i < nhp; i++ {
		ports = append(ports, fmt.Sprintf("%s%d", hotplugPortPrefix, i))
	}
	if o.Stealth {
		ports = append(ports, lanPortID+"0", lanPortID+"1")
	}
	for i, id := range ports {
		mf := ""
		if i == 0 && len(ports) > 1 {
			mf = ",multifunction=on"
		}
		env["QFA_EARLY_ARGS"] += fmt.Sprintf(" -device pcie-root-port,id=%s,bus=pcie.0,addr=0x1c.%d,chassis=%d,slot=%d%s", id, i, 0x60+i, i, mf)
	}
	if o.Kernel != "" {
		if appendLine, err = m.writeKernelConfig(dir, img, o); err != nil {
			return spec, false, "", err
		}
		env["ARGUMENTS"] += " -readconfig " + runInGuest + "/kernel.cfg"
	}
	if o.ISO != "" {
		isoEnv(env, dir, o)
	} else if img.OS == "windows" {
		windowsEnv(env, kdnetMACFor(firstNonEmpty(macOf, id), o.Stealth), !o.NoHyperV, o.HvSyndbg, o.VBS, o.Stealth)
		if o.VBS {
			// qemux hides VT-x from Windows guests by default.
			env["VMX"] = "Y"
		}
	} else {
		// The kernel's qemu_fw_cfg driver (CONFIG_FW_CFG_SYSFS) hands QEMU
		// its VMCOREINFO here, which dump-guest-memory embeds in the ELF
		// dump: crash and drgn find KASLR offsets and the kernel version.
		env["ARGUMENTS"] += " -device vmcoreinfo"
	}
	if o.fork != nil {
		env["ARGUMENTS"] += " -incoming defer"
	}
	if img.BootMode != "" {
		env["BOOT_MODE"] = img.BootMode
	}
	for k, v := range img.Env {
		env[k] = v
	}
	if img.Agent == "isa-serial" {
		// The agent on COM1 instead of a virtio-serial port, with a 4 KiB
		// receive FIFO (qfa's patch 0002) for the host's large writes;
		// the serial console socket stays, unattached.
		env["SERIAL"] = "none"
		env["QGA"] = ""
		env["ARGUMENTS"] += " -chardev socket,id=qfaqga,path=" + runInGuest + "/qga.sock,server=on,wait=off" +
			" -device isa-serial,chardev=qfaqga,index=0,rx-fifo-size=4096" +
			" -chardev socket,id=qfacon,path=" + runInGuest + "/serial.sock,server=on,wait=off"
	}
	// CPU profile and stealth: their strings (brand, SMBIOS, models) have
	// spaces, so they go in a config file QEMU reads.
	var machineCfg string
	if cpu != nil {
		cpuEnv(env, cpu, o.VBS, o.CPUs, cores, threads)
		machineCfg += cpuConfig(cpu)
	}
	if o.Stealth {
		stealthEnv(env, ident)
		machineCfg += stealthConfig(ident, img.OS == "windows")
		// qfa's OVMF (patches/ovmf) for the modes that boot the plain one:
		// it boots with the CPU's host bridge id and has no EDK II traits;
		// its variable store has the OEM's Secure Boot keys.
		switch env["BOOT_MODE"] {
		case "", "uefi", "windows", "windows_plain":
			env["QFA_OVMF_CODE"] = ident.sys.chipset.ovmfCode()
			// qfa's OVMF verifies Secure Boot variables in SMM (images/qemu/
			// Dockerfile): SMM on, its variable store writable only from SMM.
			env["SMM"] = "Y"
			machineCfg += globalCfg("cfi.pflash01", "secure", "on")
			secureBoot = img.OS == "windows"
			if o.SecureBoot != nil {
				secureBoot = *o.SecureBoot
			}
			sb := ""
			if secureBoot {
				sb = "-sb"
			}
			env["QFA_OVMF_VARS"] = "OVMF_VARS_4M.qfa-" + ident.sys.oem + sb + ".fd"
		default:
			if o.SecureBoot != nil && *o.SecureBoot {
				return spec, false, "", fmt.Errorf("secure_boot: the image boots in mode %q, not plain UEFI", env["BOOT_MODE"])
			}
		}
		// Real CPUs have an invariant TSC; QEMU allows snapshots with it
		// when the TSC frequency is fixed (x-tsc-frequency-host: the host's).
		env["CPU_FLAGS"] = strings.ReplaceAll(env["CPU_FLAGS"], "-invtsc", "+invtsc,x-tsc-frequency-host=on")
		env["ARGUMENTS"] += stealthAudio + stealthOnboard(ident)
		// pvpanic (ACPI QEMU0001), vmcoreinfo (fw_cfg, whose ACPI node
		// stealth drops) and the virtio-scsi dump controller are QEMU's own.
		for _, dev := range []string{" -device pvpanic -action panic=pause", " -device vmcoreinfo", " -device virtio-scsi-pci,id=qfascsi"} {
			env["ARGUMENTS"] = strings.ReplaceAll(env["ARGUMENTS"], dev, "")
		}
	}
	if machineCfg != "" {
		if err := os.WriteFile(filepath.Join(dir, "run", "machine.cfg"), []byte(machineCfg), 0o644); err != nil {
			return spec, false, "", err
		}
		env["ARGUMENTS"] += " -readconfig " + runInGuest + "/machine.cfg"
	}
	hw := hardwareArgs(o.Disks, o.CDROM)
	if err := writeSeed(ctx, dir, id, o.Name, o.CloudInit); err != nil {
		return spec, false, "", fmt.Errorf("cloud-init: %w", err)
	}
	if o.CloudInit != nil {
		hw = append(hw, seedArgs()...)
	}
	if o.Stealth {
		ramMiB, _ := ParseRAM(o.RAM)
		args, blobs := stealthSMBIOS(ident, runInGuest, min(max(o.HotplugPorts, 0), 6), o.Network != "none", ramMiB)
		args = append(args, hw...)
		blobs["qemu.args"] = []byte(strings.Join(args, "\n") + "\n")
		for name, b := range blobs {
			if err := os.WriteFile(filepath.Join(dir, "run", name), b, 0o644); err != nil {
				return spec, false, "", err
			}
		}
		env["QFA_ARGS_FILE"] = runInGuest + "/qemu.args"
	} else if len(hw) > 0 {
		if img.ContainerImage != "" {
			return spec, false, "", fmt.Errorf("extra disks and CD drives need qfa's QEMU container, not %s", img.ContainerImage)
		}
		if err := os.WriteFile(filepath.Join(dir, "run", "qemu.args"), []byte(strings.Join(hw, "\n")+"\n"), 0o644); err != nil {
			return spec, false, "", err
		}
		env["QFA_ARGS_FILE"] = runInGuest + "/qemu.args"
	}
	var envList []string
	for k, v := range env {
		envList = append(envList, k+"="+v)
	}
	sort.Strings(envList)

	cimg := img.ContainerImage
	if cimg == "" {
		cimg = m.cfg.QemuImage
	}
	var qemuBind []string
	if o.QemuBuild != "" {
		if !kernelBuildRe.MatchString(o.QemuBuild) {
			return spec, false, "", fmt.Errorf("invalid qemu_build %q", o.QemuBuild)
		}
		bin := filepath.Join(m.cfg.Root, "artifacts", "qemu", o.QemuBuild, "qemu-system-x86_64")
		if _, err := os.Stat(bin); err != nil {
			return spec, false, "", fmt.Errorf("qemu_build %s: no qemu-system-x86_64 (is it a successful build_qemu build?)", o.QemuBuild)
		}
		qemuBind = []string{bin + ":/usr/bin/qemu-system-x86_64:ro"}
	}
	if err := m.cfg.Runtime.PullIfMissing(ctx, cimg); err != nil {
		return spec, false, "", fmt.Errorf("pull %s: %w", cimg, err)
	}
	stop := 5
	if rrMode != "" {
		entry = rrCommand(rrMode, o)
	}
	exposed, published := portBindings(o.Ports)
	if o.Network == "none" {
		exposed, published = nil, nil
	}
	spec = dockerapi.ContainerSpec{
		ExposedPorts: exposed,
		Image:        cimg,
		Entrypoint:   entry,
		Env:          envList,
		Labels:       map[string]string{labelVM: id, labelImage: img.Name},
		StopTimeout:  &stop,
		HostConfig: dockerapi.HostConfig{
			Binds: append([]string{
				filepath.Join(m.cfg.Root, "images") + ":/base:ro",
				filepath.Join(dir, "disk") + ":/storage",
				filepath.Join(dir, "run") + ":" + runInGuest,
				filepath.Join(m.cfg.Root, "artifacts") + ":/artifacts:ro",
			}, append(append(qemuBind, isoBinds(m.cfg.Root, dir, o)...), cdBinds(m.cfg.Root, o)...)...),
			Devices: []dockerapi.Device{
				{PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rwm"},
				{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"},
			},
			CapAdd:       []string{"NET_ADMIN"},
			PortBindings: published,
		},
	}
	return spec, secureBoot, appendLine, nil
}

func (m *Manager) Create(ctx context.Context, o CreateOptions) (*VM, error) {
	if o.Owner == "" {
		o.Owner = ownerOf(ctx)
	}
	var img *Image
	var err error
	switch {
	case o.ISO != "":
		img, err = m.isoImage(&o)
	case o.baseImage != nil && o.clone != nil:
		img = o.baseImage
	default:
		img, err = m.image(ctx, o.Image)
	}
	if err != nil {
		return nil, err
	}
	if err := validateCloudInit(o.CloudInit, img, o.Stealth); err != nil {
		return nil, fmt.Errorf("cloud-init: %w", err)
	}
	id := newID()
	if o.HotplugPorts == 0 {
		o.HotplugPorts = 4 // Meta keeps the count, 0 being none
	}
	if err := normalizePorts(o.Ports); err != nil {
		return nil, err
	}
	if err := m.portsFree("", o.Ports); err != nil {
		return nil, err
	}
	if o.Firewall != nil {
		if err := o.Firewall.normalize(); err != nil {
			return nil, fmt.Errorf("firewall: %w", err)
		}
	}
	if err := validateHardware(o.Disks, o.CDROM, o.Stealth); err != nil {
		return nil, err
	}
	pl, err := m.plan(img, &o, id)
	if err != nil {
		return nil, err
	}
	// A new overlay starts small; a fork's state file is linked, not
	// copied; a replay copies the recorded disk.
	if err := m.checkDisk(1<<30, "a new VM"); err != nil {
		return nil, err
	}
	rrMode, macOf := pl.rrMode, pl.macOf
	release, err := m.admit(id, o.RAM, o.CPUs, true)
	if err != nil {
		return nil, err
	}
	defer release()
	m.mu.Lock()
	m.creating[id] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.creating, id)
		m.mu.Unlock()
	}()
	dir := filepath.Join(m.cfg.Root, "vms", id)
	for _, d := range []string{"disk", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o777); err != nil {
			return nil, err
		}
	}
	_ = os.Chmod(filepath.Join(dir, "run"), 0o777)
	cleanup := func() { _ = os.RemoveAll(dir) }

	overlay := filepath.Join(dir, "disk", "data.qcow2")
	backing := m.basePath(img.File)
	if o.fork != nil {
		for _, l := range o.fork.layers {
			if err := os.Link(l, filepath.Join(dir, "disk", filepath.Base(l))); err != nil {
				cleanup()
				return nil, fmt.Errorf("link fork layer: %w", err)
			}
		}
		if err := os.Link(o.fork.state, filepath.Join(dir, "run", forkStateFile)); err != nil {
			cleanup()
			return nil, fmt.Errorf("link fork state: %w", err)
		}
		backing = o.fork.top
	}
	if o.replay != nil {
		// A copy: replaying writes to the disk again (from snapshot "init").
		if err := copyFile(overlay, o.replay.disk); err != nil {
			cleanup()
			return nil, fmt.Errorf("copy recorded disk: %w", err)
		}
		if err := os.Link(o.replay.log, filepath.Join(dir, "run", rrLogFile)); err != nil {
			cleanup()
			return nil, fmt.Errorf("link replay log: %w", err)
		}
	} else if o.clone != nil {
		if err := m.checkDisk(cloneNeed(ctx, o.clone.dir), "a clone's disks"); err != nil {
			cleanup()
			return nil, err
		}
		if err := cloneDisks(ctx, o.clone.dir, filepath.Join(dir, "disk")); err != nil {
			cleanup()
			return nil, fmt.Errorf("clone %s: %w", o.clone.of, err)
		}
	} else if o.ISO != "" {
		// The container creates the blank disk (DISK_SIZE); the install
		// gets what it needs beside it.
		if err := m.prepareInstall(ctx, dir, o); err != nil {
			cleanup()
			return nil, err
		}
		if m.cfg.Native != nil {
			if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-f", "qcow2", overlay, fmt.Sprintf("%dG", o.DiskGiB)).CombinedOutput(); err != nil {
				cleanup()
				return nil, fmt.Errorf("qemu-img create: %v: %s", err, out)
			}
		}
	} else if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-u", "-f", "qcow2", "-F", "qcow2",
		"-b", backing, overlay, fmt.Sprintf("%dG", o.DiskGiB)).CombinedOutput(); err != nil {
		cleanup()
		return nil, fmt.Errorf("qemu-img create: %v: %s", err, out)
	}
	_ = os.Chmod(overlay, 0o666)

	spec, secureBoot, appendLine, err := m.containerSpec(ctx, id, dir, img, o, pl)
	if err != nil {
		cleanup()
		return nil, err
	}
	cname := "qfa-vm-" + id
	cid, err := m.cfg.Runtime.Create(ctx, cname, spec)
	if err != nil {
		cleanup()
		return nil, err
	}
	vm := &VM{
		Meta: Meta{
			ID: id, Name: o.Name, Image: img.Name, OS: img.OS, ContainerID: cid, ContainerName: cname,
			RAM: o.RAM, CPUs: o.CPUs, Network: o.Network, DiskGiB: o.DiskGiB, CreatedAt: time.Now().UTC(),
			Kernel: o.Kernel, KernelAppend: appendLine, NoHyperV: o.NoHyperV, HvSyndbg: o.HvSyndbg, VBS: o.VBS, Stealth: o.Stealth, CPU: o.CPU, SecureBoot: secureBoot, Agent: img.Agent, Profile: o.Profile, QemuBuild: o.QemuBuild, HotplugPorts: max(o.HotplugPorts, 0),
			Disks: o.Disks, CDROM: o.CDROM, BaseImage: o.baseImage,
			Ports: o.Ports, Firewall: o.Firewall, CloudInit: o.CloudInit, NetHook: m.cfg.Native == nil && o.Network != "none" && rrMode == "",
			Runtime: m.runtimeName(), Accel: m.accelOf(o),
			RR: rrMode, ReplayOf: replayOf(o), Pinned: o.Pinned,
			ISO: o.ISO, Install: installMeta(o), Deploy: o.Deploy, Owner: o.Owner,
		},
		dir: dir,
		log: m.cfg.Log.With("vm", id),
	}
	ttl := o.TTL
	if ttl == 0 {
		ttl = m.cfg.Limits.DefaultTTL
	}
	if ttl > 0 {
		t := vm.CreatedAt.Add(ttl).Truncate(time.Second)
		vm.ExpiresAt = &t
	}
	if vm.Events, err = events.Open(filepath.Join(dir, eventsFile), eventsKept); err != nil {
		_ = m.cfg.Runtime.Remove(context.WithoutCancel(ctx), cid)
		cleanup()
		return nil, err
	}
	fail := func(err error) (*VM, error) {
		_ = m.cfg.Runtime.Remove(context.WithoutCancel(ctx), cid)
		vm.Events.Close()
		cleanup()
		return nil, err
	}
	if err := vm.saveMeta(); err != nil {
		return fail(err)
	}
	if err := m.cfg.Runtime.Start(ctx, cid); err != nil {
		return fail(err)
	}
	if o.ISO != "" {
		// An install prepares its media first (dockurr/windows rebuilds the
		// ISO with its answer file: minutes): the VM is listed meanwhile,
		// and QMP attached when QEMU is up.
		m.mu.Lock()
		m.vms[id] = vm
		m.mu.Unlock()
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "created", Source: "qfa", Detail: "installing from " + o.ISO})
		go m.installWatch(vm)
		m.followDeploy(vm)
		return vm, nil
	}
	if err := m.attach(ctx, vm, 5*time.Minute); err != nil {
		logs, _ := m.cfg.Runtime.Logs(context.WithoutCancel(ctx), cid, 30)
		return fail(fmt.Errorf("%w\ncontainer log tail:\n%s", err, serial.Clean(logs)))
	}
	if o.fork != nil {
		vm.ForkOf, vm.MACOf = o.fork.of, macOf
		_ = vm.saveMeta()
		lctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		err := loadForkState(lctx, vm)
		cancel()
		if err != nil {
			logs, _ := m.cfg.Runtime.Logs(context.WithoutCancel(ctx), cid, 30)
			return fail(fmt.Errorf("load fork state: %w\ncontainer log tail:\n%s", err, serial.Clean(logs)))
		}
	}
	m.mu.Lock()
	m.vms[id] = vm
	m.mu.Unlock()
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "created", Source: "qfa"})
	return vm, nil
}

// eventsFile is the VM's persisted event log (in its directory), keeping
// eventsKept events.
const (
	eventsFile = "events.jsonl"
	eventsKept = 1000
)

// Dir is the VM's directory on the host.
func (vm *VM) Dir() string { return vm.dir }

// Root is QFA_ROOT.
func (m *Manager) Root() string { return m.cfg.Root }

func (vm *VM) saveMeta() error {
	b, _ := json.MarshalIndent(vm.Meta, "", "  ")
	return os.WriteFile(filepath.Join(vm.dir, "vm.json"), b, 0o644)
}

// attach waits for the QMP socket and connects QMP and the serial console.
func (m *Manager) attach(ctx context.Context, vm *VM, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := filepath.Join(vm.dir, "run")
	var q *qmp.Client
	for {
		var err error
		q, err = qmp.Dial(ctx, filepath.Join(run, "qmp.sock"), vm.onQMPEvent)
		if err == nil {
			break
		}
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("cannot connect to QMP socket: %w", err)
		}
		st, ierr := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
		if ierr == nil && !st.Running && st.Status != "created" {
			return fmt.Errorf("VM container stopped (status %s, exit %d) before QMP came up", st.Status, st.ExitCode)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for QMP: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
	}
	con, err := serial.Dial(ctx, filepath.Join(run, "serial.sock"), serialBufSize, vm.onSerialLine)
	if err != nil {
		q.Close()
		return fmt.Errorf("serial: %w", err)
	}
	ga := qga.New(filepath.Join(run, "qga.sock"))
	if vm.Agent == "isa-serial" {
		ga.SetMaxRequest(qga.SerialRequestMax)
	}
	if vm.RR == "record" {
		// Serial input reaches a recording guest without flow control.
		con.SetPace(rrConsolePace, rrConsoleDelay)
		ga = qga.NewPipe(filepath.Join(run, rrAgentPipe))
	}
	ga.PollTimeout = vm.patience(10 * time.Second)
	vm.mu.Lock()
	vm.qmp, vm.console, vm.qga = q, con, ga
	vm.mu.Unlock()
	go func() {
		<-q.Done()
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "qmp_disconnected", Source: "qfa",
			Detail: "QEMU closed the control connection (VM exited or container stopped)"})
	}()
	return nil
}

// Recover reattaches to VM containers left running by a previous server.
func (m *Manager) Recover(ctx context.Context) {
	m.cleanCollected()
	list, err := m.cfg.Runtime.ListByLabel(ctx, labelVM)
	if err != nil {
		m.cfg.Log.Warn("recover: list containers", "err", err)
		return
	}
	var stopped []*VM
	defer func() { m.autostart(ctx, stopped) }()
	for _, s := range list {
		id := s.Labels[labelVM]
		if !idRe.MatchString(id) {
			continue
		}
		dir := filepath.Join(m.cfg.Root, "vms", id)
		b, err := os.ReadFile(filepath.Join(dir, "vm.json"))
		if err != nil {
			m.cfg.Log.Warn("recover: no metadata, skipping", "vm", id, "err", err)
			continue
		}
		vm := &VM{dir: dir, log: m.cfg.Log.With("vm", id)}
		if err := json.Unmarshal(b, &vm.Meta); err != nil {
			continue
		}
		if vm.Events, err = events.Open(filepath.Join(dir, eventsFile), eventsKept); err != nil {
			m.cfg.Log.Warn("recover: events log", "vm", id, "err", err)
			vm.Events = events.NewLog(eventsKept)
		}
		if vm.ISO != "" && vm.Deploy != nil && vm.Deploy.State == "installing" {
			// An install may still be preparing its media.
			go m.installWatch(vm)
			m.followDeploy(vm)
		} else if s.State == "running" {
			if err := m.attach(ctx, vm, 15*time.Second); err != nil {
				m.cfg.Log.Warn("recover: attach failed", "vm", id, "err", err)
			}
		} else {
			stopped = append(stopped, vm)
		}
		m.mu.Lock()
		m.vms[id] = vm
		m.mu.Unlock()
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "recovered", Source: "qfa", Detail: "container state: " + s.State})
		m.cfg.Log.Info("recovered VM", "vm", id, "state", s.State)
	}
}

// Get returns a VM by ID.
func (m *Manager) Get(id string) (*VM, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vm, ok := m.vms[id]
	if !ok {
		return nil, fmt.Errorf("no VM with id %q", id)
	}
	return vm, nil
}

// List returns all VMs, oldest first.
func (m *Manager) List() []*VM {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*VM, 0, len(m.vms))
	for _, vm := range m.vms {
		out = append(out, vm)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Destroy kills the VM container and deletes its disk and state.
func (m *Manager) Destroy(ctx context.Context, id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid VM id %q", id)
	}
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	if vm.protected() {
		return ErrProtected
	}
	if !vm.lifecycle.TryLock() {
		return ErrBusy
	}
	defer vm.lifecycle.Unlock()
	vm.closeConns()
	if err := m.cfg.Runtime.Remove(ctx, vm.ContainerID); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.vms, id)
	m.mu.Unlock()
	vm.Events.Close()
	return os.RemoveAll(filepath.Join(m.cfg.Root, "vms", id))
}

func (vm *VM) closeConns() {
	vm.killDebugger()
	vm.killKD()
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.qmp != nil {
		vm.qmp.Close()
	}
	if vm.console != nil {
		vm.console.Close()
	}
	if vm.qga != nil {
		vm.qga.Close()
	}
}

// Status is a point-in-time view of a VM.
type Status struct {
	Meta
	Container  string    `json:"container_state"`
	QEMU       string    `json:"qemu_state,omitempty"`
	GuestAgent bool      `json:"guest_agent"`
	LastEvent  int64     `json:"last_event_seq"`
	SerialEnd  int64     `json:"serial_cursor"`
	KD         *KDStatus `json:"kd,omitempty"`
	// HypervisorKD is the session debugging the hypervisor (kd_attach
	// target=hypervisor).
	HypervisorKD *KDStatus       `json:"hypervisor_kd,omitempty"`
	Debugger     *DebuggerStatus `json:"debugger,omitempty"`
	// HaltedBy: the debugger that holds the whole guest halted. QEMU says
	// "running" even so where the debugger is kd.
	HaltedBy string `json:"halted_by,omitempty"`
}

// Status inspects the container, QEMU and the guest agent.
func (m *Manager) Status(ctx context.Context, id string) (*Status, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	st := &Status{Meta: vm.Meta, LastEvent: vm.Events.Last()}
	if kd := vm.KDStatus(); kd.Attached {
		st.KD = &kd
	}
	if kd := vm.KDStatusOf(true); kd.Attached {
		st.HypervisorKD = &kd
	}
	st.Debugger = vm.DebuggerStatus()
	st.HaltedBy = st.haltedBy()
	if cs, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID); err == nil {
		st.Container = cs.Status
	} else {
		st.Container = "unknown: " + err.Error()
	}
	if q, err := vm.QMP(); err == nil {
		var s struct {
			Status string `json:"status"`
		}
		if q.Execute(ctx, "query-status", nil, &s) == nil {
			st.QEMU = s.Status
		}
	}
	if c, err := vm.Console(); err == nil {
		st.SerialEnd = c.End()
	}
	if st.QEMU == "running" && st.HaltedBy == "" {
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		st.GuestAgent = vm.QGA().Ping(pctx) == nil
		cancel()
	}
	return st, nil
}

// ---------------------------------------------------------------- accessors

// vncSocket is QEMU's VNC WebSocket in a VM's run dir.
const vncSocket = "vnc-ws.sock"

// VNCSocket returns the host path of the VM's VNC WebSocket, or "" when it
// has none (VMs created before qfa set it up, record/replay VMs).
func (vm *VM) VNCSocket() string {
	p := filepath.Join(vm.RunDir(), vncSocket)
	if st, err := os.Stat(p); err != nil || st.Mode()&os.ModeSocket == 0 {
		return ""
	}
	return p
}

// ErrNotAttached means the VM has no live QEMU connection.
var ErrNotAttached = errors.New("VM is not running or qfa lost its connection to QEMU")

// QMP returns the live QMP client.
func (vm *VM) QMP() (*qmp.Client, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.qmp == nil {
		return nil, ErrNotAttached
	}
	select {
	case <-vm.qmp.Done():
		return nil, ErrNotAttached
	default:
	}
	return vm.qmp, nil
}

// Console returns the serial console.
func (vm *VM) Console() (*serial.Console, error) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.console == nil {
		return nil, ErrNotAttached
	}
	return vm.console, nil
}

// QGA returns the guest agent client.
func (vm *VM) QGA() *qga.Client {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if vm.qga == nil {
		vm.qga = qga.New(filepath.Join(vm.dir, "run", "qga.sock"))
		vm.qga.PollTimeout = vm.patience(10 * time.Second)
	}
	return vm.qga
}

// RunDir is the server-side path of the VM's socket directory.
func (vm *VM) RunDir() string { return filepath.Join(vm.dir, "run") }

// ---------------------------------------------------------------- events

func (vm *VM) onQMPEvent(e qmp.Event) {
	ev := events.Event{Time: e.Time(), Source: "qmp", Type: strings.ToLower(e.Event)}
	if len(e.Data) > 0 {
		// Numbers stay exact: bugcheck parameters are 64-bit.
		d := json.NewDecoder(bytes.NewReader(e.Data))
		d.UseNumber()
		_ = d.Decode(&ev.Data)
	}
	switch e.Event {
	case "GUEST_PANICKED", "GUEST_CRASHLOADED":
		ev.Class, ev.Type = events.ClassCrash, "guest_panicked"
		ev.Detail = "guest reported a panic via pvpanic/hv-crash; VM is paused (panic=pause) for inspection"
		if ev.Data["action"] == "run" { // it says it handles the crash itself: Windows writes its dump and reboots
			ev.Detail = "guest reported a panic via pvpanic and goes on by itself (a crash dump, a reboot)"
		}
	case "WATCHDOG":
		ev.Class = events.ClassCrash
	case "STOP", "RESUME":
		if vm.Debugging() && !vm.userDebugging() {
			// gdb's stops: published as debug events, and a tracing
			// breakpoint (dbg_trace) makes thousands of them.
			return
		}
		ev.Class = events.ClassLifecycle
	case "SHUTDOWN", "RESET", "POWERDOWN", "SUSPEND", "WAKEUP":
		ev.Class = events.ClassLifecycle
	case "DEVICE_DELETED":
		// device_del completes when the guest has released the device.
		if id, _ := ev.Data["device"].(string); id == "" {
			return // a device without an id (a child of one): noise
		}
		ev.Class = events.ClassLifecycle
	default:
		return // JOB_STATUS_CHANGE, NIC_RX_FILTER_CHANGED, ... are noise for agents
	}
	vm.Events.Publish(ev)
}

var crashPatterns = []struct {
	typ string
	re  *regexp.Regexp
}{
	{"kernel_panic", regexp.MustCompile(`Kernel panic - not syncing`)},
	{"kasan", regexp.MustCompile(`KASAN: |KFENCE: |UBSAN: `)},
	{"oops", regexp.MustCompile(`\bOops\b|general protection fault|BUG: unable to handle|BUG: kernel NULL pointer`)},
	{"bug", regexp.MustCompile(`\bBUG: `)},
	{"lockdep", regexp.MustCompile(`possible (circular|recursive) locking dependency|inconsistent lock state`)},
	{"hung_task", regexp.MustCompile(`blocked for more than \d+ seconds`)},
	{"soft_lockup", regexp.MustCompile(`soft lockup - CPU#|rcu_sched self-detected stall|rcu: INFO: rcu_.* detected stalls`)},
	{"warning", regexp.MustCompile(`WARNING: CPU: \d+ PID: \d+`)},
}

func (vm *VM) onSerialLine(line string, end int64) {
	if strings.Contains(line, "---[ end ") {
		return // repeats what the report began with
	}
	for _, p := range crashPatterns {
		if p.re.MatchString(line) {
			cur := end - int64(len(line)) - 1
			if cur < 0 {
				cur = 0
			}
			vm.Events.Publish(events.Event{Class: events.ClassCrash, Type: p.typ, Source: "serial",
				Detail: strings.TrimSpace(line), Data: map[string]any{"serial_cursor": cur}})
			return
		}
	}
}

// Migratable Hyper-V enlightenments. qemux/qemu would use hv_passthrough for
// Windows, which QEMU refuses to snapshot, so they are listed explicitly.
const hvFlags = "hv-relaxed,hv-vapic,hv-spinlocks=0x1fff,hv-vpindex,hv-runtime,hv-synic,hv-stimer,hv-time,hv-reset"

// hvSerialOpts gives a VBS VM's COM3 a 4 KiB receive buffer (qfa's QEMU
// patch 0002): hvix64 polls the port and gives up on a kd packet that does
// not arrive within ~70 ms, which kd's 1.3 KB packets miss when QEMU's
// 16550 hands them over a few bytes per main-loop round trip.
func hvSerialOpts(vbs bool) string {
	if !vbs {
		return ""
	}
	return ",rx-fifo-size=4096"
}

// windowsEnv adds the Windows-specific devices:
//   - COM2 (kd.sock): the target's kernel debug link (bcdedit debugport:2);
//   - COM3 (kdhost.sock): where kd.exe listens when this VM is a debugger
//     (its own kernel keeps COM2), and the hypervisor's debug port on a VBS
//     VM (kd_configure hypervisor=on);
//   - virtio-serial port org.qfa.kd.0 (ctl.sock): kd.exe's console, relayed
//     by qfa-winhelper.exe;
//   - virtio-serial port org.qfa.files.0 (files.sock): files from
//     qfa-server to qfa-winhelper.exe (symbols, crash dumps);
//   - an e1000e NIC on a unix stream socket (kdnet.sock), bridged by
//     qfa-server to another VM for KDNET;
//   - vmcoreinfo, through which the guest's fwcfg driver hands QEMU the
//     crash dump header for dump-guest-memory -w (kd_dump);
//   - an empty virtio-scsi controller (qfascsi) for hot-plugged dump disks.
//
// A stealth VM gets neither the virtio-serial ports (it cannot be a
// debugger VM) nor, without VBS, COM3.
func windowsEnv(env map[string]string, kdMAC string, hyperV, syndbg, vbs, stealth bool) {
	env["HV"] = "N"
	env["BOOT_MODE"] = "windows"
	if hyperV {
		env["CPU_FLAGS"] = "-invtsc," + hvFlags
	}
	if hyperV && syndbg {
		// hv-syndbg: the Hyper-V synthetic debugger (kd_configure
		// transport=syndbg). QEMU sends the guest's KDNET packets as UDP to
		// 127.0.0.1:50000 in the container, where a relay sidecar picks them
		// up (internal/syndbg). Non-migratable: blocks snapshots.
		env["CPU_FLAGS"] += ",hv-syndbg"
		env["ARGUMENTS"] += " -device vmbus-bridge,irq=15 -device hv-syndbg,host_ip=127.0.0.1,host_port=50000"
	}
	env["ARGUMENTS"] += " -chardev socket,id=qfakd,path=" + runInGuest + "/kd.sock,server=on,wait=off" +
		" -device isa-serial,chardev=qfakd,index=1"
	if !stealth || vbs {
		env["ARGUMENTS"] += " -chardev socket,id=qfakdh,path=" + runInGuest + "/kdhost.sock,server=on,wait=off" +
			" -device isa-serial,chardev=qfakdh,index=2" + hvSerialOpts(vbs)
	}
	if !stealth {
		env["ARGUMENTS"] += " -device virtio-serial-pci,id=qfaser" +
			" -chardev socket,id=qfactl,path=" + runInGuest + "/ctl.sock,server=on,wait=off" +
			" -device virtserialport,bus=qfaser.0,chardev=qfactl,name=org.qfa.kd.0" +
			" -chardev socket,id=qfafiles,path=" + runInGuest + "/files.sock,server=on,wait=off" +
			" -device virtserialport,bus=qfaser.0,chardev=qfafiles,name=org.qfa.files.0"
	}
	env["ARGUMENTS"] += " -device vmcoreinfo" +
		" -device virtio-scsi-pci,id=qfascsi" +
		" -netdev stream,id=qfakdn,server=on,addr.type=unix,addr.path=" + runInGuest + "/kdnet.sock" +
		" -device e1000e,netdev=qfakdn,mac=" + kdMAC + kdnetBus(stealth)
}

// kdnetMACFor is the MAC of a VM's KDNET NIC: QEMU's OUI, or a stealth
// VM's vendor one.
func kdnetMACFor(id string, stealth bool) string {
	if stealth {
		return stealthKDNetMAC(id)
	}
	return kdnetMAC(id)
}

// kdnetMAC derives the MAC of the KDNET NIC from the VM id, so the two ends
// of a bridged debug link never collide.
func kdnetMAC(id string) string {
	h := sha256.Sum256([]byte(id))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], h[2])
}

// macID is the id this VM's NIC MACs derive from.
func (vm *VM) macID() string { return firstNonEmpty(vm.MACOf, vm.ID) }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func replayOf(o CreateOptions) string {
	if o.replay != nil {
		return o.replay.of
	}
	return ""
}

// ownerOf is the user a VM made in ctx belongs to: the signed-in user, or
// none (access control off, QFA_TOKEN, stdio, qfa itself).
func ownerOf(ctx context.Context) string {
	if id := auth.From(ctx); id != nil && (id.Via == "session" || id.Via == "token") {
		return id.User
	}
	return ""
}

// withOwner is ctx acting for a VM's owner (work qfa does on its own for
// a user's VM, such as an ISO deploy it finishes).
func withOwner(ctx context.Context, user string) context.Context {
	if user == "" {
		return ctx
	}
	return auth.With(ctx, &auth.Identity{User: user, Role: auth.Operator, Via: "session"})
}
