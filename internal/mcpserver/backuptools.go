package mcpserver

import (
	"context"
	"slices"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
	"qfa/internal/vmm"
)

// Backups, the task log and usage history.

type backupCreateIn struct {
	VMID string `json:"vm_id" jsonschema:"VM id"`
	Mode string `json:"mode,omitempty" jsonschema:"a running VM: live (default: QEMU copies the disks as they were at the start while the VM keeps running), suspend (paused while its disk files are copied) or stop (shut down, backed up, started again). All are crash-consistent but stop"`
	Note string `json:"note,omitempty" jsonschema:"a note kept with the backup"`
	Wait int    `json:"wait,omitempty" jsonschema:"wait up to this many seconds for the backup to finish (default 0: return the task at once; task_info waits)"`
}

type backupRestoreIn struct {
	BackupID     string `json:"backup_id" jsonschema:"<vm id>/<time>, from backup_list"`
	Name         string `json:"name,omitempty" jsonschema:"the new VM's name (default: <name>-restored)"`
	TTL          string `json:"ttl,omitempty" jsonschema:"the new VM's lifetime, e.g. 4h (default: the server's; none: no expiry)"`
	Pinned       bool   `json:"pinned,omitempty" jsonschema:"the new VM never expires"`
	SameIdentity bool   `json:"same_identity,omitempty" jsonschema:"keep the backed-up VM's identity (MACs, stealth serials; Windows activation may depend on them): only once that VM is destroyed"`
	Wait         int    `json:"wait,omitempty" jsonschema:"wait up to this many seconds for the restore (default 0)"`
}

type backupScheduleIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	Every  string `json:"every,omitempty" jsonschema:"back the VM up this often, e.g. 24h or 7d (at least 1h)"`
	Keep   int    `json:"keep,omitempty" jsonschema:"keep this many scheduled backups (default 7; older ones are deleted; backups made by hand stay)"`
	Mode   string `json:"mode,omitempty" jsonschema:"live (default), suspend or stop"`
	Remove bool   `json:"remove,omitempty" jsonschema:"remove the VM's schedule"`
}

type backupListOut struct {
	Backups []vmm.BackupInfo `json:"backups"`
}

type taskListIn struct {
	VMID    string `json:"vm_id,omitempty" jsonschema:"only this VM's tasks"`
	Running bool   `json:"running,omitempty" jsonschema:"only unfinished tasks"`
	Limit   int    `json:"limit,omitempty" jsonschema:"at most this many (default 50)"`
}

type taskIDIn struct {
	TaskID string `json:"task_id" jsonschema:"task id (task_list)"`
	Wait   int    `json:"wait,omitempty" jsonschema:"task_info: wait up to this many seconds for the task to end (at most 600)"`
}

type taskListOut struct {
	Tasks []vmm.Task `json:"tasks"`
}

type metricsIn struct {
	VMID  string `json:"vm_id,omitempty" jsonschema:"VM id; omitted or host: the host's"`
	Range string `json:"range,omitempty" jsonschema:"hour (10 s points; default), day (5 min) or week (30 min)"`
}

type metricsOut struct {
	VM     string            `json:"vm"`
	Range  string            `json:"range"`
	Step   int               `json:"step_seconds"`
	Points []vmm.MetricPoint `json:"points"`
}

func (s *Server) waitTask(ctx context.Context, t *vmm.Task, secs int) (*vmm.Task, error) {
	if secs <= 0 {
		return t, nil
	}
	return s.mgr.TaskInfo(ctx, t.ID, time.Duration(min(secs, 3600))*time.Second)
}

func (s *Server) registerBackupTools() {
	addTool(s, &mcp.Tool{Name: "backup_create", Description: "Back a VM up: its disks flattened (independent of the base image) and compressed, its firmware variables and settings, in QFA_ROOT/backups. A running VM is paused only while its disk files are copied (crash-consistent: like a power cut; mode=stop for a clean shutdown). Runs as a task (task_info task_id wait=...); one backup or restore at a time, the others queue. backup_restore makes a VM of it."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in backupCreateIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.Backup(ctx, in.VMID, vmm.BackupOptions{Mode: in.Mode, Note: in.Note})
			if err != nil {
				return nil, nil, err
			}
			t2, err := s.waitTask(ctx, t, in.Wait)
			return nil, t2, err
		})
	addTool(s, &mcp.Tool{Name: "backup_list", Description: "List backups (vm_id: of that VM), newest first: id, VM, time, mode, size, disks, whether the VM still exists, and its settings.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
			VMID string `json:"vm_id,omitempty" jsonschema:"only this VM's backups (also a destroyed VM's id)"`
		}) (*mcp.CallToolResult, backupListOut, error) {
			list, err := s.mgr.Backups(in.VMID)
			if id := auth.From(ctx); id != nil && !id.Everything() {
				list = slices.DeleteFunc(list, func(b vmm.BackupInfo) bool {
					if b.VMExists {
						return !s.sees(ctx, b.VM)
					}
					return id.VMRole(b.Meta.Owner, b.Meta.Shares) == ""
				})
			}
			return nil, backupListOut{Backups: list}, err
		})
	addTool(s, &mcp.Tool{Name: "backup_delete", Description: "Delete a backup.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in struct {
			BackupID string `json:"backup_id" jsonschema:"<vm id>/<time>, from backup_list"`
		}) (*mcp.CallToolResult, okOut, error) {
			err := s.mgr.DeleteBackup(in.BackupID)
			return nil, okOut{OK: err == nil}, err
		})
	addTool(s, &mcp.Tool{Name: "backup_restore", Description: "Restore a backup into a new VM (the backed-up VM, if it still exists, is left alone): its disks, hardware, settings, notes and tags; a new identity unless same_identity. Works when the base image is gone. Runs as a task; its result is the new VM."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in backupRestoreIn) (*mcp.CallToolResult, *vmm.Task, error) {
			ttl, err := parseTTL(in.TTL)
			if err != nil {
				return nil, nil, err
			}
			t, err := s.mgr.Restore(ctx, in.BackupID, vmm.RestoreOptions{Name: in.Name, TTL: ttl, Pinned: in.Pinned, SameIdentity: in.SameIdentity})
			if err != nil {
				return nil, nil, err
			}
			t2, err := s.waitTask(ctx, t, in.Wait)
			return nil, t2, err
		})
	addTool(s, &mcp.Tool{Name: "backup_schedule", Description: "Back a VM up on a schedule (every, e.g. 24h), keeping its newest `keep` scheduled backups; remove=true removes the schedule. The schedule is in vm_status (backup_schedule). A VM with a schedule usually wants vm_ttl none (pinned): backups of an expired VM stay, though."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in backupScheduleIn) (*mcp.CallToolResult, vmm.Meta, error) {
			var sc *vmm.BackupSchedule
			if !in.Remove {
				if in.Keep == 0 {
					in.Keep = 7
				}
				sc = &vmm.BackupSchedule{Every: in.Every, Keep: in.Keep, Mode: in.Mode}
			}
			vm, err := s.mgr.SetBackupSchedule(in.VMID, sc)
			if err != nil {
				return nil, vmm.Meta{}, err
			}
			return nil, vm.Meta, nil
		})
	addTool(s, &mcp.Tool{Name: "task_list", Description: "qfa's long operations (backups, restores, image copies, clones): state (queued, running, done, failed, cancelled), progress, times, the last log line. Unfinished first, then newest.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in taskListIn) (*mcp.CallToolResult, taskListOut, error) {
			if in.Limit <= 0 {
				in.Limit = 50
			}
			return nil, taskListOut{Tasks: s.VisibleTasks(ctx, in.VMID, in.Running, in.Limit)}, nil
		})
	addTool(s, &mcp.Tool{Name: "task_info", Description: "A task with its whole log and result; wait=N waits up to N seconds for it to end. Many clients give up on a call after 60 s: wait=45, and call again while it runs.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in taskIDIn) (*mcp.CallToolResult, *vmm.Task, error) {
			t, err := s.mgr.TaskInfo(ctx, in.TaskID, time.Duration(min(max(in.Wait, 0), 600))*time.Second)
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "task_cancel", Description: "Stop a running task (what it made so far is removed; a VM it paused or stopped is resumed or started)."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in taskIDIn) (*mcp.CallToolResult, okOut, error) {
			err := s.mgr.CancelTask(in.TaskID)
			return nil, okOut{OK: err == nil}, err
		})
	addTool(s, &mcp.Tool{Name: "vm_metrics", Description: "Usage history of a VM (or the host): CPU (% of one CPU for a VM, of all CPUs for the host), memory in use, network and disk throughput (bytes/s), host load; over the last hour (10 s points), day (5 min) or week (30 min). Sampled every 10 s while qfa runs.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in metricsIn) (*mcp.CallToolResult, metricsOut, error) {
			if in.Range == "" {
				in.Range = "hour"
			}
			vm := in.VMID
			if vm == "" {
				vm = "host"
			}
			pts, step, err := s.mgr.MetricSeries(vm, in.Range)
			return nil, metricsOut{VM: vm, Range: in.Range, Step: step, Points: pts}, err
		})
}
