package mcpserver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/gc"
	"qfa/internal/vmm"
)

// parseTTL reads a VM lifetime: a duration, or "none"/"0" (no expiry,
// returned as -1). An empty string is 0 (the default).
func parseTTL(s string) (time.Duration, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return 0, nil
	case "none", "0", "never", "off":
		return -1, nil
	}
	d, err := vmm.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < time.Minute {
		return 0, fmt.Errorf("ttl %q is shorter than a minute", s)
	}
	return d, nil
}

type ttlIn struct {
	VMID   string `json:"vm_id" jsonschema:"VM id"`
	TTL    string `json:"ttl,omitempty" jsonschema:"new lifetime from now, e.g. 4h or 2d; none: never expires. Omit to leave it"`
	Pinned *bool  `json:"pinned,omitempty" jsonschema:"true: the VM never expires (whatever its ttl) and gc-like cleanup leaves it alone; false: unpin"`
}

type gcIn struct {
	OlderThan string `json:"older_than,omitempty" jsonschema:"only what finished longer ago than this (default: the server's QFA_GC_AGE, normally 7d), e.g. 2d, 12h"`
	DryRun    *bool  `json:"dry_run,omitempty" jsonschema:"report what would be removed without removing it (default true; pass false to remove)"`
}

type systemOut struct {
	vmm.Usage
	BuildsRunning int        `json:"builds_running"`
	BuildsQueued  int        `json:"builds_queued"`
	MaxBuilds     int        `json:"max_builds,omitempty"`
	GCAge         string     `json:"gc_age,omitempty"`
	LastGC        *gc.Report `json:"last_gc,omitempty"`
}

// SystemStatus is the host's view for agents and the web UI.
func (s *Server) SystemStatus() systemOut {
	out := systemOut{Usage: s.mgr.Usage()}
	out.BuildsRunning, out.BuildsQueued = s.bld.Running()
	out.MaxBuilds = s.bld.MaxRunning()
	if s.GC != nil {
		out.LastGC = s.GC.Last()
		if s.GCAge > 0 {
			out.GCAge = s.GCAge.String()
		}
	}
	return out
}

func (s *Server) registerOps() {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	addTool(s, &mcp.Tool{Name: "vm_ttl", Description: "Change a VM's lifetime. VMs expire (default lifetime: system_status default_ttl): an expired VM is stopped, then destroyed after a grace period, unless pinned. Give a VM you still need more time, or pin it."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ttlIn) (*mcp.CallToolResult, vmm.Meta, error) {
			var ttl *time.Duration
			if in.TTL != "" {
				d, err := parseTTL(in.TTL)
				if err != nil {
					return nil, vmm.Meta{}, err
				}
				ttl = &d
			}
			if ttl == nil && in.Pinned == nil {
				return nil, vmm.Meta{}, fmt.Errorf("give ttl, pinned or both")
			}
			m, err := s.mgr.SetLease(in.VMID, ttl, in.Pinned)
			return nil, m, err
		})

	addTool(s, &mcp.Tool{Name: "system_status", Description: "qfa's resource limits and what is in use: VMs, running RAM and vCPUs against QFA_MAX_*, free disk and the floor qfa keeps, builds running and queued, VMs about to expire, the last cleanup. Check it when a call fails with \"quota exceeded\".", Annotations: ro},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, systemOut, error) {
			out := s.SystemStatus()
			out.Usage.Expiring = slices.DeleteFunc(out.Usage.Expiring, func(l vmm.Lease) bool { return !s.sees(ctx, l.ID) })
			return nil, out, nil
		})

	addTool(s, &mcp.Tool{Name: "gc", Description: "Free disk space: removes builds (kernels, modules, drivers, QEMU) and bisections that finished more than older_than ago, kernel_symbols unused for as long, and the object directories no remaining build uses. Keeps builds a VM boots or runs on, running builds and bisections, modules' kernels, and the latest successful build of each source tree and configuration (the next build reuses it). VM directories without a VM are only reported. Dry run by default.", Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in gcIn) (*mcp.CallToolResult, *gc.Report, error) {
			if s.GC == nil {
				return nil, nil, fmt.Errorf("gc is not configured on this server")
			}
			age := s.GCAge
			if in.OlderThan != "" {
				d, err := vmm.ParseDuration(in.OlderThan)
				if err != nil {
					return nil, nil, err
				}
				age = d
			}
			if age <= 0 {
				age = 7 * 24 * time.Hour
			}
			dry := in.DryRun == nil || *in.DryRun
			if !dry {
				if err := adminOnly(ctx, "clean up (a dry run shows what would go)"); err != nil {
					return nil, nil, err
				}
			}
			r, err := s.GC.Run(ctx, gc.Options{OlderThan: age, DryRun: dry})
			return nil, r, err
		})
}
