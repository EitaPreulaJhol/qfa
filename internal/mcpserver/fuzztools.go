package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/fuzz"
	"qfa/internal/vmm"
)

type fuzzIn struct {
	VMID          string   `json:"vm_id" jsonschema:"Linux VM, ready to be fuzzed: module loaded, test program in place. It is forked, and not touched itself"`
	Command       []string `json:"command,omitempty" jsonschema:"program and arguments run once per input, without a shell; @@ is the input's file, without one the input is on stdin"`
	Device        string   `json:"device,omitempty" jsonschema:"or a device or /proc, /sys file to open per input and call ioctl, write and read on; much faster than a command"`
	Ioctls        []string `json:"ioctls,omitempty" jsonschema:"device: the ioctl numbers, e.g. 0xc0105801"`
	Cover         string   `json:"cover,omitempty" jsonschema:"regexp of the functions whose coverage guides the fuzzer, matched with 'function' or 'function [module]' as in /proc/kallsyms, e.g. '\\[mydrv\\]' or '^ext4_'. Set it: without, all code counts, and with a command that is mostly exec's"`
	Seeds         []string `json:"seeds,omitempty" jsonschema:"inputs to start from, as text (device: what to write)"`
	SeedsBase64   []string `json:"seeds_base64,omitempty" jsonschema:"the same, binary"`
	ArtifactID    string   `json:"artifact_id,omitempty" jsonschema:"go on from an earlier run's corpus, or from one crash's input"`
	Dict          []string `json:"dict,omitempty" jsonschema:"words worth trying, as text or 0x... bytes in hex. With KCOV the values the kernel compares with are found by themselves"`
	Seconds       int      `json:"seconds,omitempty" jsonschema:"how long (default 300, max 604800)"`
	Parallel      int      `json:"parallel,omitempty" jsonschema:"clones, each with the VM's RAM and vCPUs (default 1, max 8)"`
	TimeoutMS     int      `json:"timeout_ms,omitempty" jsonschema:"command: kill it after this long (default 2000, max 60000). A guest that makes no progress for 20 s more is a hang"`
	MaxLen        int      `json:"max_len,omitempty" jsonschema:"longest input in bytes (default 4096, max 65536)"`
	MaxCrashes    int      `json:"max_crashes,omitempty" jsonschema:"stop after this many different crashes (default 20)"`
	AllowWarnings bool     `json:"allow_warnings,omitempty" jsonschema:"do not count a kernel WARNING as a crash. Then KASAN reports do not stop the kernel either"`
	Collect       bool     `json:"collect,omitempty" jsonschema:"crash_collect each different crash, without the memory dump"`
	Memory        bool     `json:"memory,omitempty" jsonschema:"with collect: with the memory dump"`
	ModuleBuilds  []string `json:"module_builds,omitempty" jsonschema:"module builds to resolve the crashes' stacks with"`
	Note          string   `json:"note,omitempty" jsonschema:"a note kept with the artifacts"`
	Wait          *int     `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 0: return the task at once, max 600); then follow it with task_info"`
}

func fuzzBytes(s string) ([]byte, error) {
	if h, ok := strings.CutPrefix(s, "0x"); ok {
		return hex.DecodeString(h)
	}
	return []byte(s), nil
}

func (s *Server) registerFuzz() {
	addTool(s, &mcp.Tool{Name: "fuzz_run", Description: "Fuzz a Linux driver or kernel interface: forks the VM, and in the clones mutates inputs and feeds them to a device (ioctl, write, read) or to a command of yours, keeping those that reach new kernel code. A crash is reported with crash_report's signature (same signature = same bug), its input is saved, run again alone to see whether it reproduces, and the clone goes back to its snapshot. Coverage (KCOV) needs a kernel built with preset fuzz, which has KASAN too; on other kernels inputs mutate blindly. Returns the crashes, their inputs (device: as a list of calls) and the corpus, as artifacts, for a next run to go on from. A task; cancelling it keeps what it found."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in fuzzIn) (*mcp.CallToolResult, *vmm.Task, error) {
			o := vmm.FuzzOptions{Cover: in.Cover, Corpus: in.ArtifactID, Duration: time.Duration(capInt(in.Seconds, 300, 604800)) * time.Second,
				Parallel: capInt(in.Parallel, 1, 8), MaxCrashes: capInt(in.MaxCrashes, 20, 1000), Collect: in.Collect, Memory: in.Memory, Modules: in.ModuleBuilds, Note: in.Note,
				Config: fuzz.Config{Command: in.Command, Device: in.Device, TimeoutMS: capInt(in.TimeoutMS, 2000, 60000), MaxLen: capInt(in.MaxLen, 4096, fuzz.MaxInput), Warnings: !in.AllowWarnings}}
			for _, x := range in.Ioctls {
				v, err := parseHex(x)
				if err != nil || v > 1<<32-1 {
					return nil, nil, fmt.Errorf("ioctls: %q is not a 32-bit hex number", x)
				}
				o.Config.Ioctls = append(o.Config.Ioctls, uint32(v))
			}
			for _, x := range in.Seeds {
				o.Seeds = append(o.Seeds, []byte(x))
			}
			for _, x := range in.SeedsBase64 {
				b, err := base64.StdEncoding.DecodeString(x)
				if err != nil {
					return nil, nil, fmt.Errorf("seeds_base64: %w", err)
				}
				o.Seeds = append(o.Seeds, b)
			}
			for _, x := range in.Dict {
				b, err := fuzzBytes(x)
				if err != nil || len(b) == 0 {
					return nil, nil, fmt.Errorf("dict: %q", x)
				}
				o.Config.Dict = append(o.Config.Dict, b)
			}
			t, err := s.mgr.Fuzz(ctx, in.VMID, o)
			if err != nil {
				return nil, nil, err
			}
			wait := 0
			if in.Wait != nil {
				wait = *in.Wait
			}
			t, err = s.waitTask(ctx, t, collectWait(&wait))
			return nil, t, err
		})
}
