package vmm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"qfa/internal/events"
)

// A VM's hardware beyond what qemux gives it (its disk, NIC, display): extra
// disks and a CD-ROM drive, on a VM made again with them (rebuild), like
// Proxmox's Hardware tab.

// Disk is an extra disk of a VM: a qcow2 file in its disk directory.
type Disk struct {
	// ID: 1 and up (the VM's own disk is 0); the file is qfa-disk<ID>.qcow2.
	ID  int `json:"id"`
	GiB int `json:"gib"`
	// Bus: "virtio" (virtio-blk) or "sata" (an AHCI port; stealth VMs, and
	// guests without virtio drivers).
	Bus string `json:"bus"`
}

// CDROM is a VM's CD/DVD drive (SATA, on qfa's AHCI controller), with an
// ISO of the store in it or empty.
type CDROM struct {
	ISO string `json:"iso,omitempty"`
	// Boot: the VM boots from the CD first (else from its disk).
	Boot bool `json:"boot,omitempty"`
}

const (
	maxDisks     = 6
	maxSATADisks = 5 // ports 1-5 of qfa's AHCI controller; port 0 is the CD's
	ahciID       = "qfaahci"
	cdDrive      = "qfacd"
	cdDevice     = "qfacd0"
	isosInGuest  = "/isos"
)

func diskFile(id int) string { return fmt.Sprintf("qfa-disk%d.qcow2", id) }

// hardwareArgs are QEMU's arguments for a VM's extra disks and CD drive
// (one per line, for QFA_ARGS_FILE: no word splitting).
func hardwareArgs(disks []Disk, cd *CDROM) []string {
	var args []string
	sata := cd != nil
	for _, d := range disks {
		sata = sata || d.Bus == "sata"
	}
	if sata {
		args = append(args, "-device", "ich9-ahci,id="+ahciID)
	}
	if cd != nil {
		drive := "if=none,id=" + cdDrive + ",media=cdrom,readonly=on"
		if cd.ISO != "" {
			drive += ",format=raw,file=" + isosInGuest + "/" + cd.ISO
		}
		boot := 10
		if cd.Boot {
			boot = 1 // before qemux's disk (3)
		}
		args = append(args, "-drive", drive, "-device", fmt.Sprintf("ide-cd,drive=%s,id=%s,bus=%s.0,bootindex=%d", cdDrive, cdDevice, ahciID, boot))
	}
	port := 1
	for _, d := range disks {
		id := fmt.Sprintf("qfadisk%d", d.ID)
		args = append(args, "-drive", fmt.Sprintf("if=none,id=%s,format=qcow2,cache=writeback,discard=unmap,file=/storage/%s", id, diskFile(d.ID)))
		if d.Bus == "sata" {
			args = append(args, "-device", fmt.Sprintf("ide-hd,drive=%s,id=%sdev,bus=%s.%d", id, id, ahciID, port))
			port++
		} else {
			args = append(args, "-device", fmt.Sprintf("virtio-blk-pci,drive=%s,id=%sdev", id, id))
		}
	}
	return args
}

func validateHardware(disks []Disk, cd *CDROM, stealth bool) error {
	if len(disks) > maxDisks {
		return fmt.Errorf("at most %d extra disks", maxDisks)
	}
	nsata := 0
	for _, d := range disks {
		switch d.Bus {
		case "sata":
			nsata++
		case "virtio":
			if stealth {
				return errors.New("a stealth VM's disks are SATA (virtio would show it is a VM)")
			}
		default:
			return fmt.Errorf("disk bus %q: virtio or sata", d.Bus)
		}
		if d.GiB < 1 || d.GiB > 4096 {
			return fmt.Errorf("disk size %d GiB: 1 to 4096", d.GiB)
		}
	}
	if nsata > maxSATADisks {
		return fmt.Errorf("at most %d SATA disks", maxSATADisks)
	}
	if cd != nil && cd.ISO != "" && !isoNameRe.MatchString(cd.ISO) {
		return fmt.Errorf("invalid ISO name %q", cd.ISO)
	}
	return nil
}

// stoppedVM locks a stopped VM's lifecycle for a change of its hardware.
func (m *Manager) stoppedVM(ctx context.Context, id, what string) (*VM, func(), error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, nil, err
	}
	if vm.RR != "" {
		return nil, nil, fmt.Errorf("a %s VM cannot change its hardware", vm.RR)
	}
	if vm.ISO != "" && vm.Deploy != nil && vm.Deploy.State == "installing" {
		return nil, nil, errors.New("the VM is installing from its ISO")
	}
	if !vm.lifecycle.TryLock() {
		return nil, nil, ErrBusy
	}
	st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
	if err != nil {
		vm.lifecycle.Unlock()
		return nil, nil, fmt.Errorf("VM container: %w", err)
	}
	if st.Running {
		vm.lifecycle.Unlock()
		return nil, nil, fmt.Errorf("stop the VM first (vm_stop): %s changes at the next boot", what)
	}
	return vm, vm.lifecycle.Unlock, nil
}

// DiskOptions change a stopped VM's disks: grow its own disk (GiB > its
// size), add an extra one (Add), or remove one (Remove: its id; the file
// is deleted).
type DiskOptions struct {
	ResizeGiB int   `json:"resize_gib,omitempty"`
	Add       *Disk `json:"add,omitempty"`
	Remove    int   `json:"remove,omitempty"`
	Resize    int   `json:"resize,omitempty"` // with ResizeGiB: which disk (0: the VM's own)
}

// SetDisks applies DiskOptions to a stopped VM and makes its container
// again. Disks only grow: the guest extends its partitions itself.
func (m *Manager) SetDisks(ctx context.Context, id string, d DiskOptions) (*VM, error) {
	vm, unlock, err := m.stoppedVM(ctx, id, "its disks")
	if err != nil {
		return nil, err
	}
	defer unlock()
	vm.mu.Lock()
	disks := append([]Disk(nil), vm.Disks...)
	own := vm.DiskGiB
	vm.mu.Unlock()
	diskDir := filepath.Join(vm.dir, "disk")
	var detail string
	switch {
	case d.Add != nil:
		nd := *d.Add
		if nd.Bus == "" {
			nd.Bus = "virtio"
			if vm.Stealth {
				nd.Bus = "sata"
			}
		}
		for _, x := range disks {
			nd.ID = max(nd.ID, x.ID)
		}
		nd.ID++
		disks = append(disks, nd)
		if err := validateHardware(disks, nil, vm.Stealth); err != nil {
			return nil, err
		}
		if err := m.checkDisk(1<<30, "a new disk"); err != nil {
			return nil, err
		}
		f := filepath.Join(diskDir, diskFile(nd.ID))
		if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-f", "qcow2", f, fmt.Sprintf("%dG", nd.GiB)).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("qemu-img create: %v: %s", err, out)
		}
		_ = os.Chmod(f, 0o666)
		detail = fmt.Sprintf("disk %d added: %d GiB %s", nd.ID, nd.GiB, nd.Bus)
	case d.Remove > 0:
		i := diskIndex(disks, d.Remove)
		if i < 0 {
			return nil, fmt.Errorf("the VM has no disk %d", d.Remove)
		}
		disks = append(disks[:i], disks[i+1:]...)
		detail = fmt.Sprintf("disk %d removed", d.Remove)
		defer os.Remove(filepath.Join(diskDir, diskFile(d.Remove)))
	case d.ResizeGiB > 0:
		file, cur := filepath.Join(diskDir, "data.qcow2"), own
		i := -1
		if d.Resize > 0 {
			if i = diskIndex(disks, d.Resize); i < 0 {
				return nil, fmt.Errorf("the VM has no disk %d", d.Resize)
			}
			file, cur = filepath.Join(diskDir, diskFile(d.Resize)), disks[i].GiB
		}
		if d.ResizeGiB <= cur {
			return nil, fmt.Errorf("disks only grow: disk %d is %d GiB", d.Resize, cur)
		}
		if d.ResizeGiB > 4096 {
			return nil, errors.New("at most 4096 GiB")
		}
		if out, err := exec.CommandContext(ctx, "qemu-img", "resize", "-q", file, fmt.Sprintf("%dG", d.ResizeGiB)).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("qemu-img resize: %v: %s", err, out)
		}
		if i < 0 {
			own = d.ResizeGiB
		} else {
			disks[i].GiB = d.ResizeGiB
		}
		detail = fmt.Sprintf("disk %d grown from %d to %d GiB (extend the partition in the guest)", d.Resize, cur, d.ResizeGiB)
	default:
		return nil, errors.New("nothing to do: resize_gib, add or remove")
	}
	if err := m.rebuild(ctx, vm, func(o *CreateOptions) { o.Disks, o.DiskGiB = disks, own }); err != nil {
		return nil, err
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "hardware", Source: "qfa", Detail: detail})
	return vm, nil
}

func diskIndex(disks []Disk, id int) int {
	for i, d := range disks {
		if d.ID == id {
			return i
		}
	}
	return -1
}

// CDROMOptions change a VM's CD drive. Drive adds (true) or removes it
// (stopped VM); ISO inserts that ISO ("" with Eject: ejects), also while
// the VM runs; Boot boots from the CD first (stopped VM).
type CDROMOptions struct {
	Drive *bool   `json:"drive,omitempty"`
	ISO   *string `json:"iso,omitempty"`
	Boot  *bool   `json:"boot,omitempty"`
}

// SetCDROM changes a VM's CD drive (see CDROMOptions).
func (m *Manager) SetCDROM(ctx context.Context, id string, c CDROMOptions) (*VM, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	vm.mu.Lock()
	var cur *CDROM
	if vm.CDROM != nil {
		x := *vm.CDROM
		cur = &x
	}
	vm.mu.Unlock()
	if c.ISO != nil && *c.ISO != "" {
		if _, err := m.ISOPath(*c.ISO); err != nil {
			return nil, err
		}
	}
	// Only the medium changes: a running VM's tray.
	if c.Drive == nil && c.Boot == nil && c.ISO != nil && cur != nil {
		if q, err := vm.QMP(); err == nil && vm.running() {
			if *c.ISO == "" {
				err = q.Execute(ctx, "eject", map[string]any{"id": cdDevice, "force": true}, nil)
			} else {
				err = q.Execute(ctx, "blockdev-change-medium", map[string]any{"id": cdDevice,
					"filename": vm.isoFile(m.cfg.Root, *c.ISO), "format": "raw", "read-only-mode": "read-only"}, nil)
			}
			if err != nil {
				return nil, fmt.Errorf("change the CD: %w", err)
			}
			vm.mu.Lock()
			vm.CDROM.ISO = *c.ISO
			vm.mu.Unlock()
			if err := vm.saveMeta(); err != nil {
				return nil, err
			}
			what := "ejected"
			if *c.ISO != "" {
				what = *c.ISO + " inserted"
			}
			vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "cdrom", Source: "qfa", Detail: "CD: " + what})
			return vm, nil
		}
	}
	next := cur
	if c.Drive != nil {
		if *c.Drive && next == nil {
			next = &CDROM{}
		} else if !*c.Drive {
			next = nil
		}
	}
	if next == nil && (c.ISO != nil && *c.ISO != "" || c.Boot != nil && *c.Boot) {
		return nil, errors.New("the VM has no CD drive: add one (drive=true)")
	}
	if next != nil {
		if c.ISO != nil {
			next.ISO = *c.ISO
		}
		if c.Boot != nil {
			next.Boot = *c.Boot
		}
	}
	if err := validateHardware(nil, next, vm.Stealth); err != nil {
		return nil, err
	}
	if cur == nil && next != nil && vm.ISO != "" {
		return nil, errors.New("an ISO install VM has its ISO already")
	}
	vm, unlock, err := m.stoppedVM(ctx, id, "its CD drive")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := m.rebuild(ctx, vm, func(o *CreateOptions) { o.CDROM = next }); err != nil {
		return nil, err
	}
	detail := "CD drive removed"
	if next != nil {
		detail = "CD drive: " + firstNonEmpty(next.ISO, "empty")
		if next.Boot {
			detail += ", boots first"
		}
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "hardware", Source: "qfa", Detail: detail})
	return vm, nil
}

// rebuild makes a stopped VM's container again from its settings, changed
// by change (as Create would: same identity, disk, firmware variables and
// snapshots), and saves them. The caller holds the VM's lifecycle lock.
func (m *Manager) rebuild(ctx context.Context, vm *VM, change func(o *CreateOptions)) error {
	vm.mu.Lock()
	meta := vm.Meta
	vm.mu.Unlock()
	o := optionsFromMeta(meta)
	change(&o)
	var img *Image
	var err error
	if o.ISO != "" {
		// Not isoImage: the deploy and disk checks are a new install's.
		img = &Image{OS: "linux", BootMode: "uefi"}
		if o.Install.OS == "windows" {
			img = &Image{OS: "windows", ContainerImage: WindowsInstallImage}
		}
		o.HotplugPorts = -1
	} else if img, err = m.vmImage(ctx, meta); err != nil {
		return fmt.Errorf("the VM's image: %w", err)
	}
	if err := validateHardware(o.Disks, o.CDROM, o.Stealth); err != nil {
		return err
	}
	pl, err := m.plan(img, &o, vm.ID)
	if err != nil {
		return err
	}
	spec, secureBoot, _, err := m.containerSpec(ctx, vm.ID, vm.dir, img, o, pl)
	if err != nil {
		return err
	}
	if err := m.cfg.Runtime.Remove(ctx, vm.ContainerID); err != nil {
		return fmt.Errorf("remove the old container: %w", err)
	}
	cid, err := m.cfg.Runtime.Create(ctx, meta.ContainerName, spec)
	if err != nil {
		return fmt.Errorf("the VM's new container (the VM cannot start until this works; retry): %w", err)
	}
	vm.mu.Lock()
	vm.ContainerID, vm.RAM, vm.CPUs, vm.Network, vm.SecureBoot = cid, o.RAM, o.CPUs, o.Network, secureBoot
	vm.CPU, vm.DiskGiB, vm.Disks, vm.CDROM = o.CPU, o.DiskGiB, o.Disks, o.CDROM
	vm.Ports, vm.Firewall, vm.NetHook, vm.CloudInit = o.Ports, o.Firewall, m.cfg.Native == nil && o.Network != "none", o.CloudInit
	vm.links = nil
	vm.mu.Unlock()
	return vm.saveMeta()
}

// optionsFromMeta are the CreateOptions that made a VM (for rebuild).
func optionsFromMeta(meta Meta) CreateOptions {
	o := CreateOptions{
		Image: meta.Image, Name: meta.Name, RAM: meta.RAM, CPUs: meta.CPUs, Network: meta.Network,
		DiskGiB: meta.DiskGiB, Kernel: meta.Kernel, kernelCmdline: meta.KernelAppend,
		NoHyperV: meta.NoHyperV, HvSyndbg: meta.HvSyndbg, VBS: meta.VBS, Stealth: meta.Stealth, CPU: meta.CPU,
		Accel: meta.askedAccel(), Profile: meta.Profile, QemuBuild: meta.QemuBuild, HotplugPorts: meta.HotplugPorts,
		ISO: meta.ISO, macOf: meta.MACOf, Disks: append([]Disk(nil), meta.Disks...),
	}
	if meta.CDROM != nil {
		c := *meta.CDROM
		o.CDROM = &c
	}
	o.Ports = append([]PortMap(nil), meta.Ports...)
	if meta.CloudInit != nil {
		c := *meta.CloudInit
		o.CloudInit = &c
	}
	if meta.Firewall != nil {
		f := *meta.Firewall
		f.Rules = append([]FirewallRule(nil), meta.Firewall.Rules...)
		o.Firewall = &f
	}
	if o.HotplugPorts == 0 {
		o.HotplugPorts = -1 // Meta keeps none as 0
	}
	if meta.Stealth {
		sb := meta.SecureBoot
		o.SecureBoot = &sb
	}
	if meta.Install != nil {
		o.Install = *meta.Install
	}
	return o
}

// cdBinds mounts the ISO store for a VM with a CD drive (its medium can
// change while it runs).
func cdBinds(root string, o CreateOptions) []string {
	if o.CDROM == nil {
		return nil
	}
	return []string{filepath.Join(root, isoDir) + ":" + isosInGuest + ":ro"}
}

// vmImage is a VM's image, or its description when the image is gone (a
// restored VM: its disks are standalone).
func (m *Manager) vmImage(ctx context.Context, meta Meta) (*Image, error) {
	img, err := m.image(ctx, meta.Image)
	if err != nil && meta.BaseImage != nil {
		c := *meta.BaseImage
		return &c, nil
	}
	return img, err
}
