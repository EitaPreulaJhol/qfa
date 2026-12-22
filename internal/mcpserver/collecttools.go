package mcpserver

import (
	"context"
	"fmt"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
	"qfa/internal/vmm"
)

// Files collected from VMs: guest files, memory dumps, packet captures.

type pullIn struct {
	VMID     string `json:"vm_id" jsonschema:"VM id"`
	Path     string `json:"path" jsonschema:"absolute guest path; * and ? match several files (at most 64), e.g. C:\\Windows\\Minidump\\*.dmp"`
	Offset   int64  `json:"offset,omitempty" jsonschema:"start at this byte"`
	MaxBytes int64  `json:"max_bytes,omitempty" jsonschema:"per file; default 16 GiB. A file cut short has truncated=true"`
	Note     string `json:"note,omitempty" jsonschema:"a note kept with the files"`
	Wait     *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type artifactSaveIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	What string `json:"what" jsonschema:"dump (the latest memory dump of kd_dump, linux_dump or mem_analyze) or capture (net_capture's pcap files)"`
	Note string `json:"note,omitempty" jsonschema:"a note kept with the files"`
	Wait *int   `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type artifactListIn struct {
	VMID string `json:"vm_id,omitempty" jsonschema:"only this VM's files (also a destroyed VM's id)"`
}

type artifactListOut struct {
	Artifacts []vmm.Artifact `json:"artifacts"`
	Bytes     int64          `json:"total_bytes"`
}

type artifactIDIn struct {
	ArtifactID string `json:"artifact_id" jsonschema:"from artifact_list"`
}

func collectWait(w *int) int {
	if w == nil {
		return 30
	}
	return min(max(*w, 0), 600)
}

// MayUseArtifact checks the caller of ctx may do need with a collected
// file: as on its VM or, once that is gone, by the owner and shares it had.
func (s *Server) MayUseArtifact(ctx context.Context, a *vmm.Artifact, need auth.Role) error {
	return s.mayUseArtifact(auth.From(ctx), a, need)
}

func (s *Server) mayUseArtifact(id *auth.Identity, a *vmm.Artifact, need auth.Role) error {
	if id == nil || id.Everything() {
		return nil
	}
	if _, err := s.mgr.Get(a.VM); err == nil {
		return s.mayUse(id, a.VM, need)
	}
	if r := id.VMRole(a.Owner, a.Shares); r == "" || !r.AtLeast(need) {
		return fmt.Errorf("%w: %s may not use artifact %s", auth.ErrDenied, id.User, a.ID)
	}
	return nil
}

func (s *Server) registerCollect() {
	addTool(s, &mcp.Tool{Name: "guest_file_pull", Description: "Copy files of any size out of the guest (kernels, drivers, crash dumps, logs) through the guest agent and keep them on the qfa host as artifacts: with SHA-256, a note and the VM's latest crash event, even after the VM is destroyed. A task; its result has each artifact's id and host path. For a short text file, guest_file_read."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in pullIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.PullFiles(ctx, in.VMID, vmm.PullOptions{Path: in.Path, Offset: in.Offset, MaxBytes: in.MaxBytes, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "artifact_save", Description: "Keep a VM's latest memory dump or its packet captures as artifacts: the next dump or capture replaces them otherwise, and they go with the VM. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactSaveIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.SaveArtifact(ctx, in.VMID, in.What, in.Note)
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "artifact_list", Description: "Files collected from VMs (guest_file_pull, artifact_save), newest first: id, VM, kind, name, source, size, SHA-256, note and host path. GET /ui/api/artifacts/<id> downloads one.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactListIn) (*mcp.CallToolResult, artifactListOut, error) {
			list, err := s.mgr.Artifacts(in.VMID)
			if err != nil {
				return nil, artifactListOut{}, err
			}
			out := artifactListOut{Artifacts: slices.DeleteFunc(list, func(a vmm.Artifact) bool {
				return s.MayUseArtifact(ctx, &a, auth.Viewer) != nil
			})}
			for _, a := range out.Artifacts {
				out.Bytes += a.Size
			}
			return nil, out, nil
		})
	addTool(s, &mcp.Tool{Name: "artifact_delete", Description: "Delete a collected file. Nothing else does: neither gc nor destroying the VM.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in artifactIDIn) (*mcp.CallToolResult, okOut, error) {
			err := s.mgr.DeleteArtifact(in.ArtifactID)
			return nil, okOut{OK: err == nil}, err
		})
}
