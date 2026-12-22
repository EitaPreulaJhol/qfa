package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

type catalogOut struct {
	Systems []vmm.CatalogOS `json:"systems"`
	Sizes   []vmm.VMSize    `json:"sizes"`
	Host    vmm.HostRuntime `json:"host_runtime"`
}

type quickIn struct {
	OS       string   `json:"os,omitempty" jsonschema:"the system: an id from os_catalog, e.g. debian-13. Downloaded the first time (hundreds of MB, checksum verified), then at hand"`
	Image    string   `json:"image,omitempty" jsonschema:"instead of os: a base image from vm_list_images"`
	Name     string   `json:"name,omitempty" jsonschema:"name the VM after the task, short and lowercase (default: the system and a number)"`
	Size     string   `json:"size,omitempty" jsonschema:"small (1 vCPU, 2G, 10 GiB), medium (default: 2 vCPUs, 4G, 20 GiB) or large (4 vCPUs, 8G, 40 GiB)"`
	CPUs     int      `json:"cpus,omitempty" jsonschema:"vCPUs instead of the size's"`
	RAM      string   `json:"ram,omitempty" jsonschema:"RAM instead of the size's, e.g. 6G"`
	DiskGiB  int      `json:"disk_gib,omitempty" jsonschema:"disk instead of the size's"`
	Network  string   `json:"network,omitempty" jsonschema:"default: isolated (internet only) where the host supports it, else nat (macOS hosts: the guest also reaches the host and its networks); none: no network, and then no guest agent on systems that do not ship it"`
	User     string   `json:"user,omitempty" jsonschema:"the login to create, with sudo (default qfa); needs password or ssh_keys"`
	Password string   `json:"password,omitempty" jsonschema:"its password, for the console and SSH. Not needed for guest_exec"`
	SSHKeys  []string `json:"ssh_keys,omitempty" jsonschema:"its SSH public keys"`
	Packages []string `json:"packages,omitempty" jsonschema:"packages to install on the first boot"`
	RunCmd   []string `json:"runcmd,omitempty" jsonschema:"shell commands to run as root on the first boot"`
	TTL      string   `json:"ttl,omitempty" jsonschema:"lifetime, e.g. 2h or 3d (default: the server's); none: no expiry"`
	Pinned   bool     `json:"pinned,omitempty" jsonschema:"never expire"`
	Wait     int      `json:"wait,omitempty" jsonschema:"wait up to this many seconds for the VM to be ready (at most 600); then, or without it, follow the task with task_info task_id wait=N"`
}

func (s *Server) registerQuick() {
	addTool(s, &mcp.Tool{Name: "os_catalog", Description: "The Linux systems vm_quick_create makes a VM of (id, version, whether it is already here or how much it downloads), the size presets, and what this host supports.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(context.Context, *mcp.CallToolRequest, empty) (*mcp.CallToolResult, catalogOut, error) {
			return nil, catalogOut{Systems: s.mgr.Catalog(), Sizes: vmm.VMSizes, Host: s.mgr.Host()}, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_quick_create", Description: "Make a ready-to-use Linux VM from nothing, in one call: only os is required. Downloads the system if it is not here, creates the VM, waits for its first boot and installs the guest agent. Runs as a task (step: download, create, boot, ready; vm as soon as there is one); its result has vm_id, ssh (a forwarded port, with a password or key) and guest_agent (guest_exec works). For kernel and driver debugging setups use vm_create profile=... instead."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in quickIn) (*mcp.CallToolResult, *vmm.Task, error) {
			ttl, err := parseTTL(in.TTL)
			if err != nil {
				return nil, nil, err
			}
			t, err := s.mgr.QuickCreate(ctx, vmm.QuickOptions{OS: in.OS, Image: in.Image, Name: in.Name, Size: in.Size, CPUs: in.CPUs, RAM: in.RAM, DiskGiB: in.DiskGiB,
				Network: in.Network, User: in.User, Password: in.Password, SSHKeys: in.SSHKeys, Packages: in.Packages, RunCmd: in.RunCmd, TTL: ttl, Pinned: in.Pinned})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, min(in.Wait, 600))
			return nil, t, err
		})
	s.srv.AddPrompt(&mcp.Prompt{Name: "new-vm", Title: "qfa: a VM for a task", Description: "Create a Linux VM for a task and do the task in it.",
		Arguments: []*mcp.PromptArgument{{Name: "task", Description: "what the VM is for", Required: true}}},
		func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			return userPrompt(newVMPrompt(req.Params.Arguments["task"])), nil
		})
	s.srv.AddPrompt(&mcp.Prompt{Name: "use-vm", Title: "qfa: work in a VM", Description: "Do a task in a VM someone already created.",
		Arguments: []*mcp.PromptArgument{{Name: "vm_id", Description: "the VM's id", Required: true}, {Name: "task", Description: "what to do in it", Required: true}}},
		func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			vm, err := s.mgr.Get(req.Params.Arguments["vm_id"])
			if err != nil {
				return nil, err
			}
			return userPrompt(useVMPrompt(vm.ID, vm.Name, req.Params.Arguments["task"])), nil
		})
}

func userPrompt(text string) *mcp.GetPromptResult {
	return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: text}}}}
}

// The web UI's hand-over texts (static/create.js) say the same.
func newVMPrompt(task string) string {
	return fmt.Sprintf("Task: %s\n\nUse the qfa MCP server. Pick a system with os_catalog and create a VM for this with vm_quick_create (os, name=<short task name>, wait=600). "+
		"When the task is done, work in the VM with guest_exec. Take snapshot_create \"clean\" before changing anything important. "+
		"Finish by telling me the VM's id, what you set up and how to reach it. Do not destroy the VM.", strings.TrimSpace(task))
}

func useVMPrompt(id, name, task string) string {
	return fmt.Sprintf("Task: %s\n\nUse the qfa MCP server, in the existing VM %s (vm_id %s): do not create another one. Start with vm_status; run commands with guest_exec, "+
		"or serial_send if the guest agent is not up. Take snapshot_create \"before-agent\" first, so the changes can be undone. "+
		"Finish by telling me what you changed. Do not destroy the VM.", strings.TrimSpace(task), name, id)
}
