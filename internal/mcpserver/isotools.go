package mcpserver

import (
	"context"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

func installOf(in createIn) vmm.InstallOptions {
	var o vmm.InstallOptions
	if in.Install != nil {
		o = *in.Install
	}
	o.Password = in.Password
	return o
}

type isoListOut struct {
	ISOs []vmm.ISO `json:"isos"`
	Hint string    `json:"hint,omitempty"`
}

type isoFetchIn struct {
	URL  string `json:"url" jsonschema:"http(s) URL of an installation ISO"`
	Name string `json:"name,omitempty" jsonschema:"file name in the store (default: the URL's, ending in .iso)"`
}

type isoRef struct {
	Name string `json:"name" jsonschema:"ISO file name (iso_list)"`
}

type reconfigureIn struct {
	VMID    string `json:"vm_id" jsonschema:"VM id (stopped: vm_stop first)"`
	RAM     string `json:"ram,omitempty" jsonschema:"new guest RAM, e.g. 8G"`
	CPUs    int    `json:"cpus,omitempty" jsonschema:"new vCPU count (a CPU profile's VM: up to the part's threads)"`
	Network string `json:"network,omitempty" jsonschema:"new network: none, isolated (internet only) or nat"`
	CPU     string `json:"cpu,omitempty" jsonschema:"new CPU profile (vm_cpu_profiles), or host for the host's CPU"`
	Start   bool   `json:"start,omitempty" jsonschema:"boot the VM afterwards"`
}

type netIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	NIC  string `json:"nic,omitempty" jsonschema:"with link: the NIC's name (from the listing; default: every NIC)"`
	Link string `json:"link,omitempty" jsonschema:"up or down: plug or unplug the NIC's cable (running VMs; the guest sees the link change)"`
}

func (s *Server) registerISOTools() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	addTool(s, &mcp.Tool{Name: "iso_list", Description: "List the installation ISOs in qfa's store (QFA_ROOT/isos: web UI upload, iso_fetch, or copied there), each with what was detected in it (volume label, root files, OS: windows, linux or other, distribution) and the suggested settings for installing it (vm_create iso=...: name, ram, cpus, disk, network, install options), fitted to qfa's free resources.", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, isoListOut, error) {
			l, err := s.mgr.ISOs()
			out := isoListOut{ISOs: l}
			if out.ISOs == nil {
				out.ISOs = []vmm.ISO{}
				out.Hint = "no ISOs yet: iso_fetch one, upload it in the web UI, or copy it to QFA_ROOT/isos"
			}
			return nil, out, err
		})
	addTool(s, &mcp.Tool{Name: "iso_fetch", Description: "Download an installation ISO into qfa's store in the background; iso_list shows the progress, then the ISO."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in isoFetchIn) (*mcp.CallToolResult, okOut, error) {
			if err := s.mgr.FetchISO(ctx, in.URL, in.Name); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true}, nil
		})
	addTool(s, &mcp.Tool{Name: "iso_delete", Description: "Delete an ISO from qfa's store (not one a VM boots).", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in isoRef) (*mcp.CallToolResult, okOut, error) {
			iso, err := s.mgr.ISOInfo(in.Name)
			if err != nil {
				return nil, okOut{}, err
			}
			if err := mayChange(ctx, "ISO", in.Name, iso.Owner); err != nil {
				return nil, okOut{}, err
			}
			if err := s.mgr.DeleteISO(in.Name); err != nil {
				return nil, okOut{}, err
			}
			return nil, okOut{OK: true}, nil
		})
	addTool(s, &mcp.Tool{Name: "deploy_finish", Description: "Finish an ISO VM's deploy (vm_create iso=... deploy=...) by hand, e.g. a Linux install whose guest reboots instead of powering off: powers the VM off, saves its disk as the deploy's image, creates the deploy's VM from it and destroys the ISO VM. Also retries a failed deploy."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in vmRef) (*mcp.CallToolResult, *vmm.Deploy, error) {
			d, err := s.mgr.FinishDeploy(ctx, in.VMID)
			return nil, d, err
		})
	addTool(s, &mcp.Tool{Name: "vm_reconfigure", Description: "Change a stopped VM's RAM, vCPUs, network (none, isolated, nat) or CPU profile: its container is made again from the VM's settings, keeping its disk, firmware variables, snapshots and (stealth) identity; a stealth VM's SMBIOS memory and NIC follow. start=true boots it afterwards. Snapshots taken with other hardware may not restore."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in reconfigureIn) (*mcp.CallToolResult, vmm.Meta, error) {
			vm, err := s.mgr.Reconfigure(ctx, in.VMID, vmm.ReconfigureOptions{RAM: in.RAM, CPUs: in.CPUs, Network: in.Network, CPU: in.CPU})
			if err != nil {
				return nil, vmm.Meta{}, err
			}
			if in.Start {
				if err := s.mgr.Start(ctx, in.VMID); err != nil {
					return nil, vm.Meta, err
				}
			}
			return nil, vm.Meta, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_network", Description: "A VM's network: its mode (none, isolated, nat; vm_reconfigure changes it), its NICs (name, MAC, model, link up or down) and the guest's interfaces and IP addresses for them (from the guest agent). link=up|down plugs or unplugs a NIC's cable on a running VM. net_capture records its traffic."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in netIn) (*mcp.CallToolResult, *vmm.NetInfo, error) {
			if in.Link != "" {
				if in.Link != "up" && in.Link != "down" {
					return nil, nil, errors.New("link must be up or down")
				}
				info, err := s.mgr.Net(ctx, in.VMID)
				if err != nil {
					return nil, nil, err
				}
				n := 0
				for _, nic := range info.NICs {
					if in.NIC == "" || in.NIC == nic.Name {
						if err := s.mgr.SetLink(ctx, in.VMID, nic.Name, in.Link == "up"); err != nil {
							return nil, nil, err
						}
						n++
					}
				}
				if n == 0 {
					return nil, nil, errors.New("no such NIC (the VM must be running and have a network)")
				}
			}
			info, err := s.mgr.Net(ctx, in.VMID)
			return nil, info, err
		})
}
