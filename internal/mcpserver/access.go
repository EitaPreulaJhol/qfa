package mcpserver

import (
	"context"
	"fmt"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
	"qfa/internal/vmm"
)

// Per-VM access (access control on): a user who is not an admin and has
// no all_vms works on the VMs it owns (made) and those shared with it,
// with at most the share's role; the other VMs, their backups and tasks
// it does not see.

// vmRole is what id may do on a VM, also a destroyed one with backups.
func (s *Server) vmRole(id *auth.Identity, vmID string) (auth.Role, error) {
	if vm, err := s.mgr.Get(vmID); err == nil {
		owner, shares := vm.Access()
		return id.VMRole(owner, shares), nil
	}
	if owner, shares, ok := s.mgr.FormerAccess(vmID); ok {
		return id.VMRole(owner, shares), nil
	}
	return "", fmt.Errorf("no VM %q", vmID)
}

// mayUse checks that id may do need on a VM.
func (s *Server) mayUse(id *auth.Identity, vmID string, need auth.Role) error {
	if id.Everything() {
		return nil
	}
	r, err := s.vmRole(id, vmID)
	switch {
	case err != nil:
		return err
	case r == "":
		return fmt.Errorf("%w: %s has no access to VM %s", auth.ErrDenied, id.User, vmID)
	case !r.AtLeast(need):
		return fmt.Errorf("%w: %s may only view VM %s", auth.ErrDenied, id.User, vmID)
	}
	return nil
}

// checkVMs checks the VMs, backups, collected files and tasks a call names.
func (s *Server) checkVMs(id *auth.Identity, tool string, readOnly bool, args any) error {
	if id.Everything() {
		return nil
	}
	m, _ := args.(map[string]any)
	need := auth.Operator
	if readOnly {
		need = auth.Viewer
	}
	str := func(k string) string { v, _ := m[k].(string); return v }
	for _, k := range []string{"vm_id", "debugger_vm_id"} {
		if v := str(k); v != "" && !(v == "host" && tool == "vm_metrics") {
			if err := s.mayUse(id, v, need); err != nil {
				return err
			}
		}
	}
	if b := str("backup_id"); b != "" {
		owner, shares, err := s.mgr.BackupAccess(b)
		if err != nil {
			return err
		}
		if r := id.VMRole(owner, shares); !r.AtLeast(need) || r == "" {
			return fmt.Errorf("%w: %s may not use backup %s", auth.ErrDenied, id.User, b)
		}
	}
	if a := str("artifact_id"); a != "" {
		art, err := s.mgr.Artifact(a)
		if err != nil {
			return err
		}
		if err := s.mayUseArtifact(id, art, need); err != nil {
			return err
		}
	}
	if t := str("task_id"); t != "" {
		task, err := s.mgr.TaskInfo(context.Background(), t, 0)
		if err != nil {
			return err
		}
		if !s.taskVisible(id, task, need) {
			return fmt.Errorf("%w: %s may not use task %s", auth.ErrDenied, id.User, t)
		}
	}
	return nil
}

// taskVisible: id started the task or may do need on its VM.
func (s *Server) taskVisible(id *auth.Identity, t *vmm.Task, need auth.Role) bool {
	if id.Everything() || t.User == id.User {
		return true
	}
	return t.VM != "" && s.mayUse(id, t.VM, need) == nil
}

// sees reports whether the caller of ctx sees a VM.
func (s *Server) sees(ctx context.Context, vmID string) bool {
	id := auth.From(ctx)
	return id == nil || s.mayUse(id, vmID, auth.Viewer) == nil
}

// visibleVMs is the VMs the caller of ctx sees.
func (s *Server) visibleVMs(ctx context.Context) []*vmm.VM {
	vms := s.mgr.List()
	if id := auth.From(ctx); id != nil && !id.Everything() {
		vms = slices.DeleteFunc(vms, func(vm *vmm.VM) bool { return !s.sees(ctx, vm.ID) })
	}
	return vms
}

// Sees is sees for the web UI (which has the identity in ctx).
func (s *Server) Sees(ctx context.Context, vmID string) bool { return s.sees(ctx, vmID) }

// MayUse is mayUse for the web UI (a nil identity: access control off).
func (s *Server) MayUse(ctx context.Context, vmID string, need auth.Role) error {
	id := auth.From(ctx)
	if id == nil {
		return nil
	}
	return s.mayUse(id, vmID, need)
}

// TaskVisible is taskVisible for the web UI.
func (s *Server) TaskVisible(ctx context.Context, t *vmm.Task) bool {
	id := auth.From(ctx)
	return id == nil || s.taskVisible(id, t, auth.Viewer)
}

type accessIn struct {
	VMID   string            `json:"vm_id"`
	Owner  *string           `json:"owner,omitempty" jsonschema:"admins: give the VM to this user (\"\": no owner, admins and all_vms users only)"`
	Shares map[string]string `json:"shares,omitempty" jsonschema:"user: operator (use it), viewer (look only) or \"\" (unshare)"`
}

type accessOut struct {
	VMID   string            `json:"vm_id"`
	Owner  string            `json:"owner,omitempty"`
	Shares map[string]string `json:"shares,omitempty"`
}

func (s *Server) registerAccess() {
	addTool(s, &mcp.Tool{Name: "vm_access", Description: "Who may use a VM (access control on: QFA_AUTH=users). A VM belongs to the user who made it; operators and viewers see and use only their VMs and those shared with them (users with all_vms, and admins, every VM). With neither owner nor shares: shows them. shares {user: operator|viewer|\"\"} shares the VM (at most the user's own role) or unshares it; the owner or an admin may. owner: admins give the VM to another user."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in accessIn) (*mcp.CallToolResult, accessOut, error) {
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, accessOut{}, err
			}
			id := auth.From(ctx)
			if in.Owner != nil || len(in.Shares) > 0 {
				owner, _ := vm.Access()
				switch {
				case id == nil:
				case in.Owner != nil && id.Role != auth.Admin:
					return nil, accessOut{}, fmt.Errorf("%w: only admins give VMs to other users", auth.ErrDenied)
				case id.Role != auth.Admin && owner != id.User:
					return nil, accessOut{}, fmt.Errorf("%w: only the VM's owner (%s) or an admin shares it", auth.ErrDenied, owner)
				}
				users := map[string]bool{}
				if in.Owner != nil && *in.Owner != "" {
					users[*in.Owner] = true
				}
				for u := range in.Shares {
					users[u] = true
				}
				if s.Auth.Enabled() {
					for u := range users {
						if !s.Auth.Exists(u) {
							return nil, accessOut{}, fmt.Errorf("no user %q", u)
						}
					}
				}
				if vm, err = s.mgr.SetAccess(in.VMID, in.Owner, in.Shares); err != nil {
					return nil, accessOut{}, err
				}
			}
			owner, shares := vm.Access()
			return nil, accessOut{VMID: vm.ID, Owner: owner, Shares: shares}, nil
		})
}

// VisibleTasks is Tasks with only those the caller of ctx sees: it asks
// for more and filters, so limit holds.
func (s *Server) VisibleTasks(ctx context.Context, vm string, running bool, limit int) []vmm.Task {
	id := auth.From(ctx)
	if id == nil || id.Everything() {
		return s.mgr.Tasks(vm, running, limit)
	}
	all := s.mgr.Tasks(vm, running, 0)
	out := []vmm.Task{}
	for i := range all {
		if s.taskVisible(id, &all[i], auth.Viewer) {
			out = append(out, all[i])
			if limit > 0 && len(out) == limit {
				break
			}
		}
	}
	return out
}

// mayChange checks the caller of ctx may change or delete an image or ISO:
// admins, or its owner. One without an owner (made before owners, or
// with access control off) only admins.
func mayChange(ctx context.Context, kind, name, owner string) error {
	id := auth.From(ctx)
	switch {
	case id == nil || id.Role == auth.Admin || owner != "" && owner == id.User:
		return nil
	case owner == "":
		return fmt.Errorf("%w: %s %s has no owner: only admins change it", auth.ErrDenied, kind, name)
	}
	return fmt.Errorf("%w: %s %s is %s's: only they or an admin change it", auth.ErrDenied, kind, name, owner)
}

// adminOnly refuses host-wide cleanups to all but admins.
func adminOnly(ctx context.Context, what string) error {
	if id := auth.From(ctx); id != nil && id.Role != auth.Admin {
		return fmt.Errorf("%w: only admins %s", auth.ErrDenied, what)
	}
	return nil
}
