package mcpserver

import (
	"context"
	"errors"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
	"qfa/internal/vmm"
)

// Tools that administer VMs, images and storage (what Proxmox's web UI does
// by hand: hardware, options, clones, the storage view).

type imageManageIn struct {
	Action      string  `json:"action" jsonschema:"list, delete, rename, copy, update or import"`
	URL         string  `json:"url,omitempty" jsonschema:"import: a disk image to download (a Linux cloud image: qcow2, raw .img, .xz); runs as a task"`
	OS          string  `json:"os,omitempty" jsonschema:"import: linux (default) or windows"`
	Name        string  `json:"name,omitempty" jsonschema:"the image (all but list)"`
	To          string  `json:"to,omitempty" jsonschema:"rename, copy: the new name"`
	Description *string `json:"description,omitempty" jsonschema:"update: the image's description"`
	CloudInit   *bool   `json:"cloud_init,omitempty" jsonschema:"update: whether it is a cloud image (cloud-init configures its first boot; the New VM wizard offers it)"`
	Background  bool    `json:"background,omitempty" jsonschema:"copy: return at once with the task (task_info follows it) instead of waiting"`
}

type imageManageOut struct {
	Images []vmm.ImageInfo `json:"images,omitempty"`
	Image  *vmm.Image      `json:"image,omitempty"`
	Task   *vmm.Task       `json:"task,omitempty"`
	OK     bool            `json:"ok"`
}

type diskIn struct {
	VMID      string `json:"vm_id" jsonschema:"VM id (stopped: vm_stop first)"`
	AddGiB    int    `json:"add_gib,omitempty" jsonschema:"add an extra disk of this size (GiB, sparse)"`
	Bus       string `json:"bus,omitempty" jsonschema:"with add_gib: virtio (default) or sata (stealth VMs: sata only)"`
	Remove    int    `json:"remove,omitempty" jsonschema:"remove the extra disk with this id, deleting its data"`
	Resize    int    `json:"resize,omitempty" jsonschema:"with resize_gib: the disk to grow (0: the VM's own disk)"`
	ResizeGiB int    `json:"resize_gib,omitempty" jsonschema:"grow the disk to this size (GiB; disks only grow, the guest extends its partition)"`
}

type cdromIn struct {
	VMID  string  `json:"vm_id" jsonschema:"VM id"`
	Drive *bool   `json:"drive,omitempty" jsonschema:"true adds a CD drive, false removes it (stopped VM)"`
	ISO   *string `json:"iso,omitempty" jsonschema:"insert this ISO of the store (iso_list); empty string ejects. On a running VM with a drive: at once"`
	Boot  *bool   `json:"boot,omitempty" jsonschema:"boot from the CD before the disk (stopped VM)"`
	Start bool    `json:"start,omitempty" jsonschema:"boot the VM afterwards"`
}

type optionsIn struct {
	VMID      string    `json:"vm_id" jsonschema:"VM id"`
	Name      *string   `json:"name,omitempty" jsonschema:"new name"`
	Notes     *string   `json:"notes,omitempty" jsonschema:"free-form notes for people (up to 8 KiB)"`
	Tags      *[]string `json:"tags,omitempty" jsonschema:"tags (lowercase, digits, . _ -), replacing the VM's"`
	Autostart *bool     `json:"autostart,omitempty" jsonschema:"qfa starts the VM when qfa starts (a host reboot)"`
	Protected *bool     `json:"protected,omitempty" jsonschema:"the VM cannot be destroyed (by hand or by expiry) while on"`
}

type cloneIn struct {
	VMID   string `json:"vm_id" jsonschema:"the VM to clone (stopped: vm_stop first)"`
	Name   string `json:"name,omitempty" jsonschema:"the clone's name (default: <name>-clone)"`
	TTL    string `json:"ttl,omitempty" jsonschema:"the clone's lifetime, e.g. 4h (default: the server's; none: no expiry)"`
	Pinned bool   `json:"pinned,omitempty" jsonschema:"the clone never expires"`
	// Background: return the task at once (task_info wait=N follows it).
	Background bool `json:"background,omitempty" jsonschema:"return at once with the task (task_info follows it) instead of waiting for the copy"`
}

type cloneOut struct {
	vmm.Meta
	Task *vmm.Task `json:"task,omitempty"`
}

func (s *Server) registerAdminTools() {
	addTool(s, &mcp.Tool{Name: "image_manage", Description: "Manage base images: list (with file size on disk, last change and the VMs made from each), delete, rename, copy (to=new name), update (description) or import (url: a disk image such as a Linux cloud image, downloaded and converted as a task; name defaults from the file name). An image VMs are made from cannot be deleted or renamed (their disks are its overlays); copy it instead. image_create_from_vm makes images from VMs; vm_create iso=... deploy=... from ISOs.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in imageManageIn) (*mcp.CallToolResult, imageManageOut, error) {
			var err error
			out := imageManageOut{}
			switch in.Action {
			case "list":
				out.Images, err = s.mgr.ImageInfos(ctx)
				if out.Images == nil {
					out.Images = []vmm.ImageInfo{}
				}
				for i := range out.Images {
					out.Images[i].UsedBy = slices.DeleteFunc(out.Images[i].UsedBy, func(v string) bool { return !s.sees(ctx, v) })
				}
			case "delete", "rename", "update":
				var owner string
				if owner, err = s.mgr.ImageOwner(ctx, in.Name); err == nil {
					err = mayChange(ctx, "image", in.Name, owner)
				}
				if err != nil {
					break
				}
				switch in.Action {
				case "delete":
					err = s.mgr.DeleteImage(in.Name)
				case "rename":
					err = s.mgr.RenameImage(in.Name, in.To)
				default:
					out.Image, err = s.mgr.UpdateImage(ctx, in.Name, vmm.ImageUpdate{Description: in.Description, CloudInit: in.CloudInit})
				}
			case "copy":
				title := "Copy of image " + in.Name + " to " + in.To
				fn := func(ctx context.Context, _ *vmm.TaskRun) (any, error) {
					return nil, s.mgr.CopyImage(ctx, in.Name, in.To)
				}
				if in.Background {
					out.Task = s.mgr.StartTask(ctx, "image_copy", "", title, fn)
				} else {
					_, err = s.mgr.RunTask(ctx, "image_copy", "", title, fn)
				}
			case "import":
				desc := ""
				if in.Description != nil {
					desc = *in.Description
				}
				out.Task, err = s.mgr.ImportImage(ctx, vmm.ImportOptions{URL: in.URL, Name: in.Name, OS: in.OS, Description: desc})
			default:
				err = errors.New("action must be list, delete, rename, copy, update or import")
			}
			out.OK = err == nil
			return nil, out, err
		})
	addTool(s, &mcp.Tool{Name: "storage_status", Description: "QFA_ROOT's disk: total, free and qfa's reserve, what each kind of content takes (images, ISOs, VM disks, builds, artifacts, caches, workspaces) and each VM's disks. Measured at most every 30 s.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, *vmm.Storage, error) {
			st := s.mgr.Storage()
			if id := auth.From(ctx); id != nil && !id.Everything() {
				c := *st
				c.VMs = slices.DeleteFunc(slices.Clone(st.VMs), func(u vmm.StorageUse) bool { return !s.sees(ctx, u.Path) })
				st = &c
			}
			return nil, st, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_disk", Description: "Change a stopped VM's disks: add_gib adds an extra disk (virtio or sata; stealth VMs sata), remove deletes one (by id, from vm_status disks), resize_gib grows the VM's own disk (resize=0) or an extra one. Disks only grow; the guest extends its partitions. Snapshots taken before may not restore."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in diskIn) (*mcp.CallToolResult, vmm.Meta, error) {
			d := vmm.DiskOptions{Remove: in.Remove, Resize: in.Resize, ResizeGiB: in.ResizeGiB}
			if in.AddGiB > 0 {
				d.Add = &vmm.Disk{GiB: in.AddGiB, Bus: in.Bus}
			}
			vm, err := s.mgr.SetDisks(ctx, in.VMID, d)
			if err != nil {
				return nil, vmm.Meta{}, err
			}
			return nil, vm.Meta, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_cdrom", Description: "A VM's CD/DVD drive (SATA): drive=true adds one (stopped VM), false removes it; iso inserts an ISO of the store (iso_list), at once on a running VM; iso=\"\" ejects; boot=true boots from the CD before the disk (stopped VM; e.g. a rescue ISO). start=true boots the VM afterwards."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cdromIn) (*mcp.CallToolResult, vmm.Meta, error) {
			vm, err := s.mgr.SetCDROM(ctx, in.VMID, vmm.CDROMOptions{Drive: in.Drive, ISO: in.ISO, Boot: in.Boot})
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
	addTool(s, &mcp.Tool{Name: "vm_options", Description: "A VM's options: name, notes, tags, autostart (qfa starts it when qfa starts) and protected (vm_destroy and expiry cannot destroy it). Omitted fields stay. vm_ttl sets its lifetime."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in optionsIn) (*mcp.CallToolResult, vmm.Meta, error) {
			vm, err := s.mgr.SetOptions(in.VMID, vmm.VMOptions{Name: in.Name, Notes: in.Notes, Tags: in.Tags, Autostart: in.Autostart, Protected: in.Protected})
			if err != nil {
				return nil, vmm.Meta{}, err
			}
			return nil, vm.Meta, nil
		})
	addTool(s, &mcp.Tool{Name: "vm_clone", Description: "Full clone of a stopped VM: a new VM with a copy of its disks (overlays keep sharing the base image) and its settings, hardware, notes and tags, but an identity of its own (MACs, stealth serials) and no snapshots. The clone boots, as vm_create's VMs do; the source stays stopped (vm_start it). For parallel copies of a running VM's state, vm_fork."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in cloneIn) (*mcp.CallToolResult, cloneOut, error) {
			ttl, err := parseTTL(in.TTL)
			if err != nil {
				return nil, cloneOut{}, err
			}
			var out cloneOut
			fn := func(ctx context.Context, t *vmm.TaskRun) (any, error) {
				vm, err := s.mgr.Clone(ctx, in.VMID, vmm.CloneOptions{Name: in.Name, TTL: ttl, Pinned: in.Pinned})
				if err != nil {
					return nil, err
				}
				out.Meta = vm.Meta
				t.Logf("VM %s created", vm.ID)
				return map[string]string{"vm_id": vm.ID}, nil
			}
			if in.Background {
				if _, err := s.mgr.Get(in.VMID); err != nil {
					return nil, out, err
				}
				return nil, cloneOut{Task: s.mgr.StartTask(ctx, "clone", in.VMID, "Clone of "+in.VMID, fn)}, nil
			}
			_, err = s.mgr.RunTask(ctx, "clone", in.VMID, "Clone of "+in.VMID, fn)
			return nil, out, err
		})
}
