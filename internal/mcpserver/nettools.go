package mcpserver

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

// The network from the host (Proxmox's firewall, port forwards and network
// view) and cloud-init.

type portsIn struct {
	VMID  string        `json:"vm_id" jsonschema:"VM id (stopped: vm_stop first)"`
	Ports []vmm.PortMap `json:"ports" jsonschema:"the VM's forwarded ports, replacing its list ([] removes them): host_port, guest_port (default: host_port), proto tcp (default) or udp, bind (host address: 127.0.0.1 default, 0.0.0.0 every interface), comment"`
}

type firewallIn struct {
	VMID    string              `json:"vm_id" jsonschema:"VM id"`
	Enabled *bool               `json:"enabled,omitempty" jsonschema:"turn the firewall on or off (omitted: show it)"`
	In      string              `json:"in,omitempty" jsonschema:"traffic to the guest no rule matches: drop (default) or accept"`
	Out     string              `json:"out,omitempty" jsonschema:"traffic from the guest no rule matches: accept (default) or drop"`
	Rules   *[]vmm.FirewallRule `json:"rules,omitempty" jsonschema:"the rules, replacing the VM's, first match wins: dir in|out, action accept|drop|reject, proto tcp|udp|icmp|any, port (guest port in, remote port out; 80 or 8000-8100), cidr (remote address or network), comment"`
}

type cloudInitIn struct {
	VMID   string         `json:"vm_id" jsonschema:"VM id (stopped: vm_stop first)"`
	Config *vmm.CloudInit `json:"config,omitempty" jsonschema:"the configuration (user, password, ssh_keys, hostname, packages, runcmd, agent, user_data); omitted with remove=false: show it"`
	Remove bool           `json:"remove,omitempty" jsonschema:"remove the VM's cloud-init seed"`
	Start  bool           `json:"start,omitempty" jsonschema:"boot the VM afterwards"`
}

type cloudInitOut struct {
	CloudInit *vmm.CloudInit `json:"cloud_init"`
	Note      string         `json:"note,omitempty"`
}

// netVM is a VM in network_status.
type netVM struct {
	ID          string        `json:"id"`
	Name        string        `json:"name,omitempty"`
	State       string        `json:"state"`
	Mode        string        `json:"mode"`
	ContainerIP string        `json:"container_ip,omitempty"`
	NICs        []vmm.NIC     `json:"nics,omitempty"`
	GuestAgent  bool          `json:"guest_agent"`
	Ports       []vmm.PortMap `json:"ports"`
	Firewall    struct {
		Enabled bool   `json:"enabled"`
		In      string `json:"in,omitempty"`
		Out     string `json:"out,omitempty"`
		Rules   int    `json:"rules"`
		Applied bool   `json:"applied"`
		Note    string `json:"note,omitempty"`
		Error   string `json:"error,omitempty"`
	} `json:"firewall"`
}

type networkOut struct {
	VMs []netVM `json:"vms"`
}

func (s *Server) registerNetTools() {
	addTool(s, &mcp.Tool{Name: "vm_ports", Description: "Forward host ports to a stopped VM's guest ports (nat or isolated network): e.g. host 2222 to guest 22 for SSH. The list replaces the VM's; the VM's container is made again. Bound to 127.0.0.1 unless bind says otherwise (0.0.0.0: every interface of the host, reachable from the network). vm_firewall filters what comes in."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in portsIn) (*mcp.CallToolResult, vmm.Meta, error) {
			vm, err := s.mgr.SetPorts(ctx, in.VMID, in.Ports)
			if err != nil {
				return nil, vmm.Meta{}, err
			}
			return nil, vm.Meta, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_firewall", Description: "A VM's firewall: what reaches the guest (in: forwarded ports, other containers) and what it sends (out). Rules are checked in order, the first match decides; unmatched traffic follows in/out (accept or drop); replies to allowed traffic always pass. Changes apply at once, also while the VM runs. With no enabled, in, out or rules: shows the firewall and whether the VM's container runs it."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in firewallIn) (*mcp.CallToolResult, *vmm.FirewallState, error) {
			cur, err := s.mgr.FirewallInfo(in.VMID)
			if err != nil || in.Enabled == nil && in.In == "" && in.Out == "" && in.Rules == nil {
				return nil, cur, err
			}
			f := cur.Firewall
			if in.Enabled != nil {
				f.Enabled = *in.Enabled
			}
			if in.In != "" {
				f.In = in.In
			}
			if in.Out != "" {
				f.Out = in.Out
			}
			if in.Rules != nil {
				f.Rules = *in.Rules
			}
			st, err := s.mgr.SetFirewall(ctx, in.VMID, f)
			return nil, st, err
		})
	addTool(s, &mcp.Tool{Name: "vm_cloudinit", Description: "cloud-init for a Linux cloud image's VM (image_manage action=import makes images of cloud images): a user with sudo, its password and SSH keys, the hostname, packages and commands, applied on the next boot (a changed configuration applies again). qemu-guest-agent is installed unless agent=false, so guest_exec works. Needs a network for packages (nat). The seed is a read-only virtio disk labelled cidata. vm_create cloud_init=... sets it at creation."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cloudInitIn) (*mcp.CallToolResult, cloudInitOut, error) {
			if in.Config == nil && !in.Remove {
				vm, err := s.mgr.Get(in.VMID)
				if err != nil {
					return nil, cloudInitOut{}, err
				}
				return nil, cloudInitOut{CloudInit: vm.CloudInit}, nil
			}
			c := in.Config
			if in.Remove {
				c = nil
			}
			vm, err := s.mgr.SetCloudInit(ctx, in.VMID, c)
			if err != nil {
				return nil, cloudInitOut{}, err
			}
			out := cloudInitOut{CloudInit: vm.CloudInit, Note: "applied at the next boot"}
			if in.Start {
				if err := s.mgr.Start(ctx, in.VMID); err != nil {
					return nil, out, err
				}
				out.Note = "the VM is booting with it"
			}
			return nil, out, nil
		})
	addTool(s, &mcp.Tool{Name: "network_status", Description: "Every VM's network: mode (none, nat, isolated), the container's address, the NICs with MACs and the guest's addresses (from its guest agent), forwarded ports and the firewall's state.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, networkOut, error) {
			vms := s.visibleVMs(ctx)
			out := networkOut{VMs: make([]netVM, len(vms))}
			var wg sync.WaitGroup
			for i, vm := range vms {
				wg.Add(1)
				go func() {
					defer wg.Done()
					c, cancel := context.WithTimeout(ctx, 4*time.Second)
					defer cancel()
					n := netVM{ID: vm.ID, Name: vm.Name, Mode: vm.Network, Ports: append([]vmm.PortMap{}, vm.Ports...), State: "stopped"}
					if st, ip := s.mgr.ContainerIP(c, vm.ID); st != "" {
						n.State, n.ContainerIP = st, ip
					}
					if info, err := s.mgr.Net(c, vm.ID); err == nil {
						n.NICs, n.GuestAgent = info.NICs, info.GuestAgent
					}
					if fw, err := s.mgr.FirewallInfo(vm.ID); err == nil {
						n.Firewall.Enabled, n.Firewall.In, n.Firewall.Out = fw.Enabled, fw.In, fw.Out
						n.Firewall.Rules, n.Firewall.Applied, n.Firewall.Note, n.Firewall.Error = len(fw.Rules), fw.Applied, fw.Note, fw.Error
					}
					out.VMs[i] = n
				}()
			}
			wg.Wait()
			sort.Slice(out.VMs, func(i, j int) bool { return out.VMs[i].Name < out.VMs[j].Name })
			return nil, out, nil
		})
}
