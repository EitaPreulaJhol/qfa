package mcpserver

import (
	"context"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/bisect"
)

type bisectIn struct {
	Profile    string   `json:"profile,omitempty" jsonschema:"a kind=bisect profile from vm_profiles (e.g. bisect) supplying defaults for image, preset, ram, cpus, wait_for_serial, runs and timeouts"`
	Src        string   `json:"src" jsonschema:"absolute host path of the kernel git work tree (inside a workspace); only read"`
	Good       []string `json:"good" jsonschema:"revisions known good (tags, hashes, branches)"`
	Bad        string   `json:"bad" jsonschema:"revision known bad"`
	Test       string   `json:"test" jsonschema:"shell command run in the guest after boot: exit 0 = good, 125 = cannot test (skip), anything else = bad; a crash (oops, KASAN, panic...) is bad. Module .ko files from module_src are in /root"`
	Preset     string   `json:"preset,omitempty" jsonschema:"kernel build preset (default, kasan, lockdep, full, fuzz, faults)"`
	Config     []string `json:"config,omitempty" jsonschema:"extra CONFIG_X=... lines"`
	ModuleSrc  string   `json:"module_src,omitempty" jsonschema:"out-of-tree module rebuilt against every tested kernel (its .ko files are copied to /root)"`
	Runs       int      `json:"runs,omitempty" jsonschema:"test runs per commit, all must pass (default 1; more for intermittent bugs)"`
	Image      string   `json:"image,omitempty" jsonschema:"base image (default debian12-dbg)"`
	Append     string   `json:"kernel_append,omitempty"`
	RAM        string   `json:"ram,omitempty"`
	CPUs       int      `json:"cpus,omitempty"`
	WaitFor    string   `json:"wait_for_serial,omitempty" jsonschema:"serial regex meaning booted (default ':~# $')"`
	BootWaitS  int      `json:"boot_timeout_s,omitempty" jsonschema:"default 180; no boot by then = skip the commit (a crash while booting = bad)"`
	TestWaitS  int      `json:"test_timeout_s,omitempty" jsonschema:"default 120; a test still running then = bad (a hang) unless hang_is_good"`
	HangIsGood bool     `json:"hang_is_good,omitempty"`
	WaitS      int      `json:"wait_s,omitempty" jsonschema:"wait up to this long for the result before returning (default 0: return at once; poll bisect_status)"`
}

type bisectStatusIn struct {
	ID     string `json:"bisect_id,omitempty" jsonschema:"bisection id; omit to list all"`
	WaitS  int    `json:"wait_s,omitempty" jsonschema:"wait up to this long (max 1800) for it to finish"`
	Cancel bool   `json:"cancel,omitempty" jsonschema:"stop the bisection"`
}

type bisectListOut struct {
	Bisections []bisect.Status `json:"bisections"`
}

func (s *Server) registerBisect() {
	addTool(s, &mcp.Tool{Name: "kernel_bisect", Description: "Find the commit that introduced a kernel bug, like 'git bisect run': repeatedly checks out the commit halfway between good and bad (into qfa's own copy; the repository is only read), builds it, boots it in a disposable VM, runs the test there, and narrows the range. Commits that do not build or boot are skipped. Asynchronous: returns a bisect_id at once (or waits wait_s); follow it with bisect_status. Each step costs one incremental kernel build plus a boot (minutes), about log2(commits) steps."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in bisectIn) (*mcp.CallToolResult, *bisect.Status, error) {
			if in.Profile != "" {
				if err := s.applyBisectProfile(&in); err != nil {
					return nil, nil, err
				}
			}
			st, err := s.bis.Start(ctx, bisect.Options{Src: in.Src, Good: in.Good, Bad: in.Bad, Test: in.Test, Preset: in.Preset, Config: in.Config,
				ModuleSrc: in.ModuleSrc, Runs: capInt(in.Runs, 1, 20), Image: in.Image, Append: in.Append, RAM: in.RAM, CPUs: in.CPUs, WaitFor: in.WaitFor,
				BootWait: time.Duration(capInt(in.BootWaitS, 180, 1800)) * time.Second, TestWait: time.Duration(capInt(in.TestWaitS, 120, 3600)) * time.Second,
				HangIsGood: in.HangIsGood})
			if err != nil || in.WaitS <= 0 {
				return nil, st, err
			}
			st, err = s.bis.Wait(ctx, st.ID, time.Duration(capInt(in.WaitS, 0, 1800))*time.Second)
			return nil, st, err
		})

	addTool(s, &mcp.Tool{Name: "bisect_status", Description: "Progress and result of a kernel_bisect: the tested commits with verdicts and reasons, commits left, and the first bad commit when found. Without bisect_id, lists all bisections. cancel=true stops one."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in bisectStatusIn) (*mcp.CallToolResult, any, error) {
			if in.ID == "" {
				return nil, bisectListOut{Bisections: append([]bisect.Status{}, s.bis.List()...)}, nil
			}
			if in.Cancel {
				if err := s.bis.Cancel(in.ID); err != nil {
					return nil, nil, err
				}
			}
			if in.WaitS > 0 {
				st, err := s.bis.Wait(ctx, in.ID, time.Duration(capInt(in.WaitS, 0, 1800))*time.Second)
				return nil, st, err
			}
			st, err := s.bis.Get(in.ID)
			return nil, st, err
		})
}

// applyBisectProfile fills bisectIn's unset fields from a bisect profile.
func (s *Server) applyBisectProfile(in *bisectIn) error {
	p, err := s.profiles().Get(in.Profile)
	if err != nil {
		return err
	}
	if p.Kind != "bisect" {
		return fmt.Errorf("profile %s is a VM profile (vm_create profile=%s); kernel_bisect takes kind=bisect profiles", p.Name, p.Name)
	}
	set := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	set(&in.Image, p.Image)
	set(&in.Preset, p.KernelPreset)
	set(&in.RAM, p.RAM)
	set(&in.Append, p.KernelAppend)
	set(&in.WaitFor, p.WaitFor)
	if in.CPUs == 0 {
		in.CPUs = p.CPUs
	}
	if b := p.Bisect; b != nil {
		if in.Runs == 0 {
			in.Runs = b.Runs
		}
		if in.BootWaitS == 0 {
			in.BootWaitS = b.BootWaitS
		}
		if in.TestWaitS == 0 {
			in.TestWaitS = b.TestWaitS
		}
	}
	return nil
}
