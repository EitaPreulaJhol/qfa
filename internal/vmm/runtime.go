package vmm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/native"
)

// Runtime runs VMs: Docker (one qemux container each, on KVM) or the host
// itself (native.Runtime: one QEMU process each; HVF on macOS).
type Runtime interface {
	PullIfMissing(ctx context.Context, image string) error
	Create(ctx context.Context, name string, spec dockerapi.ContainerSpec) (string, error)
	Start(ctx context.Context, id string) error
	Stop(ctx context.Context, id string, timeout time.Duration) error
	Kill(ctx context.Context, id string) error
	Remove(ctx context.Context, id string) error
	Inspect(ctx context.Context, id string) (*dockerapi.State, error)
	Stats(ctx context.Context, id string) (*dockerapi.Stats, error)
	ListByLabel(ctx context.Context, label string) ([]dockerapi.Summary, error)
	Logs(ctx context.Context, id string, tail int) (string, error)
}

// HostRuntime is what VMs run on here and what that allows, for agents and
// the web UI to offer only what works.
type HostRuntime struct {
	Kind  string `json:"kind"`  // docker or native
	Accel string `json:"accel"` // kvm, hvf or tcg
	QEMU  string `json:"qemu,omitempty"`
	// Networks that vm_create network= accepts, the default for new
	// everyday VMs first.
	Networks []string `json:"networks"`
	Firewall bool     `json:"firewall"`
	// Windows guests run here; native only from ready images (nativeCheck).
	Windows bool `json:"windows"`
	Stealth bool `json:"stealth"`
	// Breakpoints: gdb can step and set breakpoints on accelerated VMs
	// (else create the VM with accel=tcg).
	Breakpoints bool   `json:"breakpoints"`
	Note        string `json:"note,omitempty"`
}

// Host describes the runtime.
func (m *Manager) Host() HostRuntime {
	q := m.cfg.Native
	if q == nil {
		return HostRuntime{Kind: "docker", Accel: "kvm", Networks: []string{"isolated", "nat", "none"}, Firewall: true, Windows: true, Stealth: true, Breakpoints: true}
	}
	h := HostRuntime{Kind: "native", Accel: q.Accel, QEMU: q.Version, Networks: []string{"nat", "none"}, Windows: true, Breakpoints: q.Accel != "hvf"}
	if q.Accel == "tcg" {
		h.Note = "VMs are emulated (slow): " + q.Why
	}
	return h
}

// runtimeNative marks VMs run by native.Runtime (Meta.Runtime).
const runtimeNative = "native"

func (m *Manager) runtimeName() string {
	if m.cfg.Native != nil {
		return runtimeNative
	}
	return ""
}

// layerPath is a fork's layer as the backing file of the disk beside it.
func (m *Manager) layerPath(file string) string {
	if m.cfg.Native != nil {
		return file
	}
	return "/storage/" + file
}

// askedAccel is the CreateOptions.Accel that made a VM.
func (m Meta) askedAccel() string {
	if m.Runtime == runtimeNative && m.Accel == "tcg" {
		return "tcg"
	}
	return ""
}

// accelOf is a new VM's Meta.Accel ("" on Docker: always KVM).
func (m *Manager) accelOf(o CreateOptions) string {
	if m.cfg.Native == nil {
		return ""
	}
	return firstNonEmpty(o.Accel, m.cfg.Native.Accel)
}

// patience is how long to wait for what takes a guest d at most, where the
// CPU is emulated: Windows with VBS then needs minutes to start PowerShell.
func (vm *VM) patience(d time.Duration) time.Duration {
	if vm.Accel == "tcg" {
		return 5 * d
	}
	return d
}

// inRun and inDisk are a file of the VM's run and disk directories as its
// QEMU sees it: in its container, or on the host.
func (vm *VM) inRun(name string) string {
	if vm.Runtime == runtimeNative {
		return filepath.Join(vm.dir, "run", name)
	}
	return runInGuest + "/" + name
}

func (vm *VM) inDisk(name string) string {
	if vm.Runtime == runtimeNative {
		return filepath.Join(vm.dir, "disk", name)
	}
	return "/storage/" + name
}

func (vm *VM) isoFile(root, name string) string {
	if vm.Runtime == runtimeNative {
		return filepath.Join(root, isoDir, name)
	}
	return isosInGuest + "/" + name
}

// basePath is an image as the backing file of a VM's disk.
func (m *Manager) basePath(file string) string {
	if m.cfg.Native != nil {
		return filepath.Join(m.cfg.Root, "images", file)
	}
	return "/base/" + file
}

// isBase and isLayer tell what a disk's backing file is: a base image, or
// a layer beside the disk (a fork's): /base/x and /storage/x in a container,
// its path and a bare file name on the host.
func isBase(backing string) bool {
	return strings.HasPrefix(backing, "/base/") || filepath.Base(filepath.Dir(backing)) == "images"
}

func isLayer(backing string) bool {
	return strings.HasPrefix(backing, "/storage/") || backing != "" && !strings.Contains(backing, "/")
}

// nativeCheck refuses what needs the VM container (its firewall, qfa's
// patched firmware, dockurr/windows) or KVM. Nothing is dropped silently:
// a VM asked to be cut off from the local network must not be on it.
func (m *Manager) nativeCheck(img *Image, o *CreateOptions) error {
	if m.cfg.Native == nil {
		if o.Accel != "" {
			return errors.New("accel is for VMs run natively (macOS); here they run on KVM")
		}
		return nil
	}
	where := "on this host (native QEMU, " + m.cfg.Native.Accel + ")"
	no := func(what, instead string) error {
		return fmt.Errorf("%s is not available %s: %s", what, where, instead)
	}
	const linux = "it needs a Linux host with KVM"
	switch {
	case o.Accel != "" && o.Accel != "tcg":
		return errors.New("accel: tcg (emulated: slow, but gdb can step and set breakpoints), or none for the host's")
	case o.Network == "isolated":
		return no("network isolated", "its firewall runs in the VM container; use nat (the guest also reaches this host and its networks) or none")
	case o.Firewall != nil && o.Firewall.Enabled:
		return no("the VM firewall", "forwarded ports only listen on the addresses you bind")
	case img.OS == "windows" && img.BootMode != "uefi" && img.BootMode != "legacy":
		return no("this Windows image", linux)
	case o.VBS && m.accelOf(*o) == "hvf":
		return no("vbs", "QEMU's HVF has no nested virtualization; accel=tcg emulates it (very slow, one vCPU), or use a Linux host with KVM")
	case o.VBS && m.accelOf(*o) == "tcg" && o.CPUs > 1:
		return no("vbs with more than one vCPU", "give cpus=1; Windows' hypervisor crashes or hangs on several emulated ones")
	case o.Stealth || o.CPU != "":
		return no("stealth and CPU profiles", linux)
	case o.Record || o.replay != nil:
		return no("record/replay", linux)
	case o.QemuBuild != "":
		return no("qemu_build", "set QFA_QEMU_BIN to run every VM on another QEMU")
	case img.ContainerImage != "":
		return no("image "+img.Name, "it runs in container "+img.ContainerImage)
	case img.Agent != "" || len(img.Env) > 0:
		return no("image "+img.Name, "it sets options of the VM container")
	}
	switch img.BootMode {
	case "", "uefi", "legacy":
	default:
		return no("boot mode "+img.BootMode, "uefi or legacy")
	}
	return nil
}

// tcgVBSCPU is a CPU on which Windows starts its hypervisor under TCG, which
// emulates AMD's SVM. Windows wants two features that TCG does not claim to
// have, and gets by without them. QEMU needs patches/0005 for it.
const tcgVBSCPU = "max,-invtsc,+vme,+fxsr-opt,x-force-features=on"

// hvfWindowsCPU is the host's CPU without two ways in which QEMU's HVF (11.1)
// makes Windows blue-screen minutes later:
//   - "host" has no extended CPUID leaves there: QEMU takes the highest one
//     for 0. Windows needs 0x80000008, the address sizes.
//   - Snapshots and forks lose the MSR TSC_AUX, which Windows sets on CPUs
//     with RDTSCP or RDPID and then checks (0x109, critical MSR modified).
const hvfWindowsCPU = "host,-invtsc,xlevel=0x80000008,-rdtscp,-rdpid"

// powerSock is the QMP socket kept for native.Runtime's Stop.
const powerSock = "run/power.sock"

// nativeSpec is containerSpec for native.Runtime: QEMU's command line, with
// the machine qemux gives a Linux VM (q35, UEFI, a virtio-scsi disk that is
// /dev/sda, virtio NIC, agent port). QEMU runs in the VM's directory:
// sockets have relative paths, since theirs must be short.
func (m *Manager) nativeSpec(ctx context.Context, id, dir string, img *Image, o CreateOptions) (spec dockerapi.ContainerSpec, appendLine string, err error) {
	q := m.cfg.Native
	accel := firstNonEmpty(o.Accel, q.Accel)
	// invtsc off: QEMU refuses snapshots with it.
	cpu := "host,-invtsc"
	switch {
	case accel == "tcg" && o.VBS:
		cpu = tcgVBSCPU
	case accel == "tcg":
		cpu = "max,-invtsc"
	case accel == "hvf" && img.OS == "windows":
		cpu = hvfWindowsCPU
	}
	// A comma ends an option's value: doubled in paths.
	file := func(p string) string { return strings.ReplaceAll(p, ",", ",,") }
	diskPath := func(name string) string { return file(filepath.Join(dir, "disk", name)) }
	a := []string{q.Bin, "-name", "qfa-" + id, "-nodefaults",
		"-machine", "q35,vmport=off", "-accel", accel, "-cpu", cpu,
		"-smp", fmt.Sprint(o.CPUs), "-m", o.RAM, "-display", "none", "-vga", "std"}
	if img.OS == "windows" {
		a = append(a, "-rtc", "base=localtime")
	}
	if img.BootMode != "legacy" {
		vars := filepath.Join(dir, "disk", "uefi.vars")
		if _, err := os.Stat(vars); errors.Is(err, os.ErrNotExist) {
			if err := copyFile(vars, q.FirmwareVars); err != nil {
				return spec, "", fmt.Errorf("firmware variables: %w", err)
			}
			_ = os.Chmod(vars, 0o644)
		}
		a = append(a, "-drive", "if=pflash,unit=0,format=raw,readonly=on,file="+file(q.FirmwareCode),
			"-drive", "if=pflash,unit=1,format=raw,file="+diskPath("uefi.vars"))
	}
	// Spare PCIe root ports for device_add, as containerSpec's.
	for i := range min(max(o.HotplugPorts, 0), 8) {
		mf := ""
		if i == 0 && o.HotplugPorts > 1 {
			mf = ",multifunction=on"
		}
		a = append(a, "-device", fmt.Sprintf("pcie-root-port,id=%s%d,bus=pcie.0,addr=0x1c.%d,chassis=%d,slot=%d%s", hotplugPortPrefix, i, i, 0x60+i, i, mf))
	}
	a = append(a,
		"-device", "virtio-scsi-pci,id=scsi0",
		"-drive", "if=none,id=data,format=qcow2,cache=writeback,discard=unmap,file="+diskPath("data.qcow2"),
		"-device", "scsi-hd,drive=data,bus=scsi0.0,bootindex=3",
		"-device", "virtio-rng-pci",
		"-device", "qemu-xhci,id=xhci", "-device", "usb-kbd,bus=xhci.0", "-device", "usb-tablet,bus=xhci.0")
	if o.ISO != "" {
		// After the disk: a blank one does not boot, an installed one does.
		a = append(a, "-drive", "if=none,id=install,media=cdrom,readonly=on,format=raw,file="+file(filepath.Join(m.cfg.Root, isoDir, o.ISO)),
			"-device", "ide-cd,drive=install,bus=ide.0,bootindex=5")
	}
	if o.Network != "none" {
		nd := "user,id=net0"
		for _, p := range o.Ports {
			host := p.Bind
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			nd += fmt.Sprintf(",hostfwd=%s:%s:%d-:%d", p.Proto, host, p.HostPort, p.GuestPort)
		}
		a = append(a, "-netdev", nd, "-device", "virtio-net-pci,netdev=net0,mac="+kdnetMAC("lan:"+firstNonEmpty(o.macOf, id)))
	}
	if o.Kernel != "" {
		if appendLine, err = m.writeKernelConfig(dir, img, o); err != nil {
			return spec, "", err
		}
		a = append(a, "-readconfig", "run/kernel.cfg")
	}
	a = append(a,
		"-qmp", "unix:run/qmp.sock,server=on,wait=off",
		"-qmp", "unix:"+powerSock+",server=on,wait=off",
		"-serial", "unix:run/serial.sock,server=on,wait=off",
		"-gdb", "unix:run/gdb.sock,server=on,wait=off",
		"-vnc", "unix:run/vnc.sock,websocket=unix:run/"+vncSocket,
		"-device", "virtio-serial-pci,id=vser0",
		"-chardev", "socket,id=qga0,path=run/qga.sock,server=on,wait=off",
		"-device", "virtserialport,bus=vser0.0,chardev=qga0,name=org.qemu.guest_agent.0",
		"-device", "pvpanic", "-action", "panic=pause", "-device", "vmcoreinfo")
	if err := writeSeed(ctx, dir, id, o.Name, o.CloudInit); err != nil {
		return spec, "", fmt.Errorf("cloud-init: %w", err)
	}
	hw := hardwareArgs(o.Disks, o.CDROM)
	if o.CloudInit != nil {
		hw = append(hw, seedArgs()...)
	}
	// These name files as the VM container sees them.
	toHost := strings.NewReplacer("file=/storage/", "file="+diskPath("")+"/", "file="+isosInGuest+"/", "file="+file(filepath.Join(m.cfg.Root, isoDir))+"/")
	for _, x := range hw {
		a = append(a, toHost.Replace(x))
	}
	if o.fork != nil {
		a = append(a, "-incoming", "defer")
	}
	return dockerapi.ContainerSpec{Image: "native", Entrypoint: a, WorkingDir: dir,
		Labels: map[string]string{labelVM: id, labelImage: img.Name, native.LabelPower: powerSock}}, appendLine, nil
}

// cpSparse copies a file by cloning its blocks where the file system can,
// keeping holes.
func cpSparse(ctx context.Context, src, dst string) error {
	args := []string{"--sparse=always", "--reflink=auto", src, dst}
	bin := "cp"
	if runtime.GOOS == "darwin" {
		bin, args = "/bin/cp", []string{"-c", src, dst} // GNU's cp may come first in $PATH
	}
	if out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput(); err != nil {
		return fmt.Errorf("copy: %v: %s", err, out)
	}
	return nil
}

// makeISO writes the files of dir on an ISO 9660 volume (Joliet) labelled
// label.
func makeISO(ctx context.Context, dst, label, dir string) error {
	var cmd *exec.Cmd
	if _, err := exec.LookPath("xorriso"); err != nil && runtime.GOOS == "darwin" {
		cmd = exec.CommandContext(ctx, "/usr/bin/hdiutil", "makehybrid", "-quiet", "-ov", "-iso", "-joliet", "-default-volume-name", label, "-o", dst, dir)
	} else {
		cmd = exec.CommandContext(ctx, "xorriso", "-as", "mkisofs", "-quiet", "-volid", label, "-joliet", "-rock", "-output", dst, dir)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", filepath.Base(cmd.Path), err, out)
	}
	return nil
}
