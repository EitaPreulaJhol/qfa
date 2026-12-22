package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

type tracePointIn struct {
	Location string         `json:"location" jsonschema:"function, file:line (qfa kernels), module!function (Windows, e.g. nt!NtCreateFile) or 0xADDR"`
	Cond     string         `json:"condition,omitempty" jsonschema:"only hits where this gdb expression is not 0, e.g. $rdx > 0x1000"`
	Log      []string       `json:"log,omitempty" jsonschema:"gdb expressions to log: registers ($rdi), memory (*(int*)($rsi+8)), and with a qfa kernel's symbols C ones (skb->len). Default: the registers of the first arguments"`
	Memory   []vmm.TraceMem `json:"memory,omitempty" jsonschema:"memory to log, as hex or text"`
}

type dbgTraceIn struct {
	VMID         string         `json:"vm_id" jsonschema:"VM id"`
	Points       []tracePointIn `json:"points" jsonschema:"1 to 16 places; up to 4 use hardware breakpoints, more software ones (Windows: at most 4, except with accel=tcg)"`
	Shell        string         `json:"shell,omitempty" jsonschema:"run this in the guest (/bin/sh -c, cmd.exe /c) while tracing; the trace ends with it"`
	Seconds      int            `json:"seconds,omitempty" jsonschema:"trace for this long at most (default 30, max 3600)"`
	MaxHits      int            `json:"max_hits,omitempty" jsonschema:"stop tracing after this many hits (default 1000, max 100000)"`
	Stack        *int           `json:"stack,omitempty" jsonschema:"callers per hit (default 1, max 32, 0: none). Without a qfa kernel's symbols only the direct caller, and only at a function's first instruction"`
	Records      int            `json:"records,omitempty" jsonschema:"hits to return with the result (default 20, max 500); the artifact has them all"`
	KernelBuild  string         `json:"kernel_build,omitempty" jsonschema:"kernel build with the symbols (default: the one the VM booted)"`
	ModuleBuilds []string       `json:"module_builds,omitempty" jsonschema:"module builds whose symbols to load"`
	Note         string         `json:"note,omitempty" jsonschema:"a note kept with the trace"`
	Wait         *int           `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

type rulesIn struct {
	VMID    string           `json:"vm_id" jsonschema:"VM id"`
	Name    string           `json:"name,omitempty" jsonschema:"the rule to set (a new one, or in place of the one of that name) or remove; none: only list"`
	Remove  bool             `json:"remove,omitempty" jsonschema:"remove the rule"`
	On      []string         `json:"on,omitempty" jsonschema:"event classes (crash, lifecycle, snapshot, info) or types (kernel_panic, kasan, hung_task, guest_panicked, shutdown, reset, ...) that trigger it"`
	Match   string           `json:"match,omitempty" jsonschema:"and only if this regexp matches the event's detail"`
	Do      []vmm.RuleAction `json:"do,omitempty" jsonschema:"actions, in order; one that fails ends the run and disables the rule"`
	MaxRuns int              `json:"max_runs,omitempty" jsonschema:"disable the rule after this many runs (default 10, max 10000)"`
	SettleS *int             `json:"settle_s,omitempty" jsonschema:"seconds between the event and the first action, for a crash report to be complete (default 3)"`
}

type rulesOut struct {
	Rules []vmm.Rule `json:"rules"`
}

func (s *Server) registerTrace() {
	addTool(s, &mcp.Tool{Name: "dbg_trace", Description: "Trace kernel functions with breakpoints that log and go on by themselves: each hit's registers, expressions, memory and callers, for a time or while a guest command runs. Returns counts per point and caller and the first hits; all of them are a JSONL artifact. Works on any kernel: names come from the qfa kernel build, else from the guest's /proc/kallsyms or, on Windows, the PDBs. The guest halts for some milliseconds per hit: use a condition or max_hits on hot functions. Not on HVF (create the VM with accel=tcg). A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in dbgTraceIn) (*mcp.CallToolResult, *vmm.Task, error) {
			o := vmm.DebugTraceOptions{Stack: 1, Duration: time.Duration(capInt(in.Seconds, 30, 3600)) * time.Second,
				MaxHits: capInt(in.MaxHits, 1000, 100000), Records: capInt(in.Records, 20, 500), Shell: in.Shell, Note: in.Note}
			o.KernelBuild = in.KernelBuild
			if in.Stack != nil {
				o.Stack = min(max(*in.Stack, 0), 32)
			}
			for _, p := range in.Points {
				o.Points = append(o.Points, vmm.TracePoint{Location: p.Location, Cond: p.Cond, Log: p.Log, Memory: p.Memory})
			}
			for _, id := range in.ModuleBuilds {
				st, err := s.bld.Get(id)
				if err != nil {
					return nil, nil, err
				}
				if st.Kind != "module" {
					return nil, nil, fmt.Errorf("build %s is not a module build", id)
				}
				o.ModuleDirs = append(o.ModuleDirs, st.ArtifactDir)
			}
			t, err := s.mgr.DebugTrace(ctx, in.VMID, o)
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
	addTool(s, &mcp.Tool{Name: "vm_rules", Description: "Event rules: what the server does by itself when something happens to a VM, with no agent waiting. E.g. on a crash: crash_collect, snapshot_restore, guest_exec the test again; the next crash triggers the rule again, up to max_runs. Each run is a task (task_info, task_cancel; cancelling disables the rule) and publishes rule_* events. Rules do not run while gdb is attached, and are not copied to clones or backups. Sets, removes or lists them."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in rulesIn) (*mcp.CallToolResult, rulesOut, error) {
			var err error
			switch {
			case in.Name == "" && (in.Remove || in.On != nil || in.Do != nil):
				err = errors.New("name is missing")
			case in.Name == "":
			case in.Remove:
				err = s.mgr.RemoveRule(in.VMID, in.Name)
			default:
				r := vmm.Rule{Name: in.Name, On: in.On, Match: in.Match, Do: in.Do, MaxRuns: in.MaxRuns, SettleS: 3}
				if r.MaxRuns == 0 {
					r.MaxRuns = 10
				}
				if in.SettleS != nil {
					r.SettleS = *in.SettleS
				}
				err = s.mgr.SetRule(ctx, in.VMID, r)
			}
			if err != nil {
				return nil, rulesOut{}, err
			}
			vm, err := s.mgr.Get(in.VMID)
			if err != nil {
				return nil, rulesOut{}, err
			}
			return nil, rulesOut{Rules: vm.Rules()}, nil
		})
}
