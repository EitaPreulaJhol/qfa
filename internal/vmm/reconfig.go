package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"qfa/internal/events"
)

// ReconfigureOptions change a stopped VM's hardware; zero values keep the
// current setting.
type ReconfigureOptions struct {
	RAM     string `json:"ram,omitempty"`
	CPUs    int    `json:"cpus,omitempty"`
	Network string `json:"network,omitempty"`
	// CPU: a CPU profile (vm_cpu_profiles); "host" for the host's CPU.
	CPU string `json:"cpu,omitempty"`
}

// Reconfigure changes a stopped VM's RAM, vCPUs, network or CPU profile:
// its container is made again from the VM's settings (as Create would,
// with the same identity, disk, firmware variables and snapshots), to be
// started with Start. A stealth VM's tables follow (SMBIOS memory devices,
// the NIC).
func (m *Manager) Reconfigure(ctx context.Context, id string, r ReconfigureOptions) (*VM, error) {
	if r.RAM != "" {
		if _, err := ParseRAM(r.RAM); err != nil {
			return nil, err
		}
	}
	if r.CPUs < 0 {
		return nil, errors.New("cpus must be positive")
	}
	vm, unlock, err := m.stoppedVM(ctx, id, "its hardware")
	if err != nil {
		return nil, err
	}
	defer unlock()
	vm.mu.Lock()
	meta := vm.Meta
	vm.mu.Unlock()
	cpu := meta.CPU
	if r.CPU == "host" {
		cpu = ""
	} else if r.CPU != "" {
		cpu = r.CPU
	}
	if err := m.rebuild(ctx, vm, func(o *CreateOptions) {
		if r.RAM != "" {
			o.RAM = r.RAM
		}
		if r.CPUs > 0 {
			o.CPUs = r.CPUs
		}
		if r.Network != "" {
			o.Network = r.Network
		}
		o.CPU = cpu
	}); err != nil {
		return nil, err
	}
	var ch []string
	if vm.RAM != meta.RAM {
		ch = append(ch, "ram "+meta.RAM+" -> "+vm.RAM)
	}
	if vm.CPUs != meta.CPUs {
		ch = append(ch, fmt.Sprintf("cpus %d -> %d", meta.CPUs, vm.CPUs))
	}
	if vm.Network != meta.Network {
		ch = append(ch, "network "+meta.Network+" -> "+vm.Network)
	}
	if vm.CPU != meta.CPU {
		ch = append(ch, "cpu "+firstNonEmpty(meta.CPU, "host")+" -> "+firstNonEmpty(vm.CPU, "host"))
	}
	if len(ch) == 0 {
		ch = append(ch, "container made again, no change")
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "reconfigured", Source: "qfa", Detail: strings.Join(ch, ", ")})
	return vm, nil
}

// NIC is one of a VM's network cards, as QEMU and the guest see it.
type NIC struct {
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	Model string `json:"model,omitempty"`
	// LinkUp: the cable is plugged in (SetLink).
	LinkUp bool `json:"link_up"`
	// Guest: the guest's interface with this MAC and its addresses (from
	// the guest agent).
	Guest string   `json:"guest_interface,omitempty"`
	IPs   []string `json:"ips,omitempty"`
}

var nicLineRe = regexp.MustCompile(`(?m)^(\S+): index=\d+,type=nic,model=([^,\s]+),macaddr=([0-9a-fA-F:]+)`)

// NetInfo is a VM's network: its mode, NICs and the guest's addresses.
type NetInfo struct {
	Mode string `json:"mode"`
	NICs []NIC  `json:"nics"`
	// GuestAgent: the addresses come from the guest agent (else unknown).
	GuestAgent bool   `json:"guest_agent"`
	Note       string `json:"note,omitempty"`
}

// Net describes a running VM's NICs: QEMU's (name, model, MAC),
// their link state, and the guest's addresses when its agent answers.
func (m *Manager) Net(ctx context.Context, id string) (*NetInfo, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	info := &NetInfo{Mode: vm.Network, NICs: []NIC{}}
	q, err := vm.QMP()
	if err != nil {
		info.Note = "the VM is not running"
		return info, nil
	}
	// "info network": one line per NIC, whatever its model (query-rx-filter
	// knows virtio-net only); the link state is qfa's (SetLink), QEMU
	// does not report it.
	var hmp string
	if err := q.Execute(ctx, "human-monitor-command", map[string]any{"command-line": "info network"}, &hmp); err != nil {
		return nil, fmt.Errorf("info network: %w", err)
	}
	vm.mu.Lock()
	links := vm.links
	vm.mu.Unlock()
	for _, mm := range nicLineRe.FindAllStringSubmatch(hmp, -1) {
		n := NIC{Name: mm[1], Model: mm[2], MAC: mm[3], LinkUp: true}
		if down, ok := links[n.Name]; ok {
			n.LinkUp = !down
		}
		info.NICs = append(info.NICs, n)
	}
	sort.Slice(info.NICs, func(i, j int) bool { return info.NICs[i].Name < info.NICs[j].Name })
	if len(info.NICs) == 0 && vm.Network == "none" {
		info.Note = "no network: stop the VM and reconfigure it with nat or isolated"
	}
	var ifs []struct {
		Name string `json:"name"`
		MAC  string `json:"hardware-address"`
		IPs  []struct {
			Addr   string `json:"ip-address"`
			Prefix int    `json:"prefix"`
		} `json:"ip-addresses"`
	}
	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw := json.RawMessage{}
	if err := vm.QGA().Call(gctx, "guest-network-get-interfaces", nil, &raw); err == nil && json.Unmarshal(raw, &ifs) == nil {
		info.GuestAgent = true
		for i := range info.NICs {
			for _, g := range ifs {
				if strings.EqualFold(g.MAC, info.NICs[i].MAC) {
					info.NICs[i].Guest = g.Name
					for _, a := range g.IPs {
						info.NICs[i].IPs = append(info.NICs[i].IPs, fmt.Sprintf("%s/%d", a.Addr, a.Prefix))
					}
				}
			}
		}
	}
	return info, nil
}

// SetLink plugs (up) or unplugs a running VM's NIC cable: the guest sees
// the link go down or up, as with a real cable.
func (m *Manager) SetLink(ctx context.Context, id, nic string, up bool) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	if err := q.Execute(ctx, "set_link", map[string]any{"name": nic, "up": up}, nil); err != nil {
		return fmt.Errorf("set_link %s: %w", nic, err)
	}
	vm.mu.Lock()
	if vm.links == nil {
		vm.links = map[string]bool{}
	}
	vm.links[nic] = !up
	vm.mu.Unlock()
	state := map[bool]string{true: "up", false: "down"}[up]
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "link_" + state, Source: "qfa", Detail: nic})
	return nil
}
