package vmm

// device_add / device_del: PCI(e) devices hot-plugged into a running VM,
// to exercise a driver's probe and remove paths (and its behaviour when a
// device appears or goes away under it) without rebooting. VMs get spare
// PCIe root ports (qfa_hp0..3) for them. Disks get a fresh qcow2 image.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"qfa/internal/events"
)

const (
	hotplugPortPrefix = "qfa_hp"
	devPrefix         = "qfa_dev_"
)

func portsOf(src Meta) int {
	if src.HotplugPorts == 0 {
		return -1 // made before hotplug ports: none, as in the source
	}
	return src.HotplugPorts
}

// DeviceOptions describes a device to add.
type DeviceOptions struct {
	Driver  string         // QEMU device type: edu, pci-testdev, nvme, virtio-blk-pci, e1000e, usb-storage...
	Name    string         // id suffix (the QEMU id is qfa_dev_<name>)
	Props   map[string]any // device properties
	DiskMiB int            // block devices: a fresh disk of this size
}

// Device is a hot-added device.
type Device struct {
	ID     string `json:"id"`
	Driver string `json:"driver"`
	Bus    string `json:"bus,omitempty"`
	Disk   string `json:"disk,omitempty"`
}

var (
	devDriverRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	devNameRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
	blockDrv    = map[string]bool{"virtio-blk-pci": true, "nvme": true, "usb-storage": true, "scsi-hd": true, "ide-hd": true}
)

// DeviceAdd hot-plugs a device into a running VM.
func (m *Manager) DeviceAdd(ctx context.Context, id string, o DeviceOptions) (*Device, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.RR != "" {
		return nil, errors.New("record/replay VMs cannot hot-plug devices")
	}
	if !devDriverRe.MatchString(o.Driver) {
		return nil, fmt.Errorf("invalid driver %q", o.Driver)
	}
	if o.Name == "" {
		o.Name = fmt.Sprintf("%d", time.Now().UnixNano()%100000)
	}
	if !devNameRe.MatchString(o.Name) {
		return nil, fmt.Errorf("invalid name %q", o.Name)
	}
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	dev := &Device{ID: devPrefix + o.Name, Driver: o.Driver}
	args := map[string]any{}
	for k, v := range o.Props {
		if k == "id" || k == "driver" {
			continue
		}
		args[k] = v
	}
	args["driver"], args["id"] = o.Driver, dev.ID

	// PCI devices go to a free spare root port, unless a bus is given.
	if _, given := args["bus"]; !given {
		var types []struct {
			Name string `json:"name"`
		}
		if err := q.Execute(ctx, "qom-list-types", map[string]any{"implements": "pci-device"}, &types); err != nil {
			return nil, err
		}
		pci := false
		for _, t := range types {
			pci = pci || t.Name == o.Driver
		}
		if pci {
			port, err := freePort(ctx, vm)
			if err != nil {
				return nil, err
			}
			args["bus"] = port
		}
	}
	if b, ok := args["bus"].(string); ok {
		dev.Bus = b
	}

	node := ""
	if o.DiskMiB > 0 || blockDrv[o.Driver] {
		if _, given := args["drive"]; !given {
			size := o.DiskMiB
			if size <= 0 {
				size = 64
			}
			file := filepath.Join(vm.dir, "disk", "hotplug-"+o.Name+".qcow2")
			if _, err := os.Stat(file); err == nil {
				return nil, fmt.Errorf("a disk named %s exists (device_del it first)", o.Name)
			}
			if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-f", "qcow2", file, fmt.Sprintf("%dM", size)).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("qemu-img: %v: %s", err, out)
			}
			node = "qfa_blk_" + o.Name
			if err := q.Execute(ctx, "blockdev-add", map[string]any{"driver": "qcow2", "node-name": node,
				"file": map[string]any{"driver": "file", "filename": vm.inDisk("hotplug-" + o.Name + ".qcow2")}}, nil); err != nil {
				_ = os.Remove(file)
				return nil, fmt.Errorf("blockdev-add: %w", err)
			}
			args["drive"] = node
			dev.Disk = file
		}
	}
	if err := q.Execute(ctx, "device_add", args, nil); err != nil {
		if node != "" {
			_ = q.Execute(context.WithoutCancel(ctx), "blockdev-del", map[string]any{"node-name": node}, nil)
			_ = os.Remove(dev.Disk)
		}
		return nil, fmt.Errorf("device_add: %w", err)
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "device_added", Source: "qfa",
		Detail: o.Driver + " " + dev.ID, Data: map[string]any{"device": dev.ID, "driver": o.Driver, "bus": dev.Bus}})
	return dev, nil
}

// freePort returns a spare root port with nothing behind it.
func freePort(ctx context.Context, vm *VM) (string, error) {
	q, err := vm.QMP()
	if err != nil {
		return "", err
	}
	var buses []struct {
		Devices []struct {
			QdevID    string `json:"qdev_id"`
			PCIBridge *struct {
				Devices []json.RawMessage `json:"devices"`
			} `json:"pci_bridge"`
		} `json:"devices"`
	}
	if err := q.Execute(ctx, "query-pci", nil, &buses); err != nil {
		return "", err
	}
	var ports []string
	for _, b := range buses {
		for _, d := range b.Devices {
			if strings.HasPrefix(d.QdevID, hotplugPortPrefix) && d.PCIBridge != nil {
				ports = append(ports, d.QdevID)
				if len(d.PCIBridge.Devices) == 0 {
					return d.QdevID, nil
				}
			}
		}
	}
	if len(ports) == 0 {
		return "", errors.New("this VM has no hotplug ports (created before qfa added them): create a new VM, or give a bus")
	}
	return "", fmt.Errorf("all %d hotplug ports are in use: device_del a device first", len(ports))
}

// DeviceDel unplugs a hot-added device and waits up to wait for the guest
// to release it. A guest that does not is itself a finding: the driver's
// remove path is stuck, or the guest ignores the unplug request.
func (m *Manager) DeviceDel(ctx context.Context, id, name string, wait time.Duration) (string, error) {
	vm, err := m.Get(id)
	if err != nil {
		return "", err
	}
	devID := name
	if !strings.HasPrefix(devID, devPrefix) {
		devID = devPrefix + name
	}
	if !devNameRe.MatchString(strings.TrimPrefix(devID, devPrefix)) {
		return "", fmt.Errorf("invalid device %q", name)
	}
	q, err := vm.QMP()
	if err != nil {
		return "", err
	}
	after := vm.Events.Last()
	if err := q.Execute(ctx, "device_del", map[string]any{"id": devID}, nil); err != nil {
		return "", fmt.Errorf("device_del: %w", err)
	}
	if wait <= 0 {
		wait = 30 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for {
		evs := vm.Events.Wait(wctx, after, []string{"device_deleted"})
		if len(evs) == 0 {
			return "", fmt.Errorf("the guest did not release %s within %s: its driver's remove path may be stuck (serial_read, crash_report), or the guest ignored the unplug; the request stays pending", devID, wait)
		}
		after = evs[len(evs)-1].Seq
		done := false
		for _, e := range evs {
			done = done || e.Data["device"] == devID
		}
		if done {
			break
		}
	}
	msg := devID + " removed"
	name = strings.TrimPrefix(devID, devPrefix)
	node := "qfa_blk_" + name
	if err := q.Execute(ctx, "blockdev-del", map[string]any{"node-name": node}, nil); err == nil {
		_ = os.Remove(filepath.Join(vm.dir, "disk", "hotplug-"+name+".qcow2"))
		msg += ", its disk deleted"
	}
	return msg, nil
}

// Devices lists a VM's hot-added devices.
func (m *Manager) Devices(ctx context.Context, id string) ([]Device, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	var props []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := q.Execute(ctx, "qom-list", map[string]any{"path": "/machine/peripheral"}, &props); err != nil {
		return nil, err
	}
	out := []Device{}
	for _, p := range props {
		if !strings.HasPrefix(p.Name, devPrefix) {
			continue
		}
		d := Device{ID: p.Name, Driver: strings.TrimSuffix(strings.TrimPrefix(p.Type, "child<"), ">")}
		var bus string
		if q.Execute(ctx, "qom-get", map[string]any{"path": "/machine/peripheral/" + p.Name, "property": "parent_bus"}, &bus) == nil {
			d.Bus = path.Base(bus) // /machine/peripheral/<port>/<port>
		}
		if f := filepath.Join(vm.dir, "disk", "hotplug-"+strings.TrimPrefix(p.Name, devPrefix)+".qcow2"); fileExists(f) {
			d.Disk = f
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
