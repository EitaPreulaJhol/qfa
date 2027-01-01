package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

type experimentPushIn struct {
	BuildID string `json:"build_id" jsonschema:"build whose artifact to copy"`
	File    string `json:"file" jsonschema:"artifact file name, e.g. hello.ko"`
	Dest    string `json:"dest" jsonschema:"absolute destination path in the guest"`
}

type experimentStepIn struct {
	Shell    string   `json:"shell,omitempty" jsonschema:"command line run through /bin/sh -c (Linux) or cmd.exe /c (Windows)"`
	Path     string   `json:"path,omitempty" jsonschema:"executable to run directly (instead of shell)"`
	Args     []string `json:"args,omitempty" jsonschema:"arguments for path"`
	TimeoutS int      `json:"timeout_s,omitempty" jsonschema:"the command is killed after this long (default 60, max 86400)"`
}

type experimentIn struct {
	VMID         string             `json:"vm_id" jsonschema:"VM in the state to start from; it is not changed"`
	Shell        string             `json:"shell,omitempty" jsonschema:"the command, if there is only one (else steps)"`
	TimeoutS     int                `json:"timeout_s,omitempty" jsonschema:"for shell (default 60, max 86400)"`
	Steps        []experimentStepIn `json:"steps,omitempty" jsonschema:"commands to run in order, at most 64; one that does not exit with 0 ends the experiment"`
	KeepGoing    bool               `json:"keep_going,omitempty" jsonschema:"go on after a command that failed or timed out"`
	Push         []experimentPushIn `json:"push,omitempty" jsonschema:"build artifacts to copy into the fork first, as guest_file_push"`
	Files        []string           `json:"files,omitempty" jsonschema:"guest files to keep as artifacts after the commands, whatever their outcome: absolute paths, * and ? match"`
	Keep         string             `json:"keep,omitempty" jsonschema:"keep the fork for inspection: never (default), crash, failure (any outcome but ok) or always; vm_destroy it after"`
	CrashWaitS   int                `json:"crash_wait_s,omitempty" jsonschema:"after the last command, how long a crash may take to show (default 5, max 600)"`
	CrashMemory  bool               `json:"crash_memory,omitempty" jsonschema:"on a crash, put the guest's memory in the archive too (big)"`
	ModuleBuilds []string           `json:"module_builds,omitempty" jsonschema:"module builds for resolving the crash's stack (crash_report)"`
	Name         string             `json:"name,omitempty" jsonschema:"the fork's name"`
	Note         string             `json:"note,omitempty" jsonschema:"note on the artifacts (default: the task's id)"`
	MaxBytes     int                `json:"max_bytes,omitempty" jsonschema:"output kept per command and stream (default 32768, max 1048576)"`
	Wait         *int               `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 45, 0: return the task at once, max 600); then follow it with task_info"`
}

// pushFile is a build artifact small enough to copy through the guest agent.
func (s *Server) pushFile(build, file string) (string, error) {
	st, err := s.bld.Get(build)
	if err != nil {
		return "", err
	}
	path, ok := st.Artifacts[file]
	if !ok {
		return "", fmt.Errorf("build %s has no artifact %q", build, file)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Size() > 64<<20 {
		return "", fmt.Errorf("artifact %s is %d bytes; the limit is 64 MiB", file, fi.Size())
	}
	return path, nil
}

func (s *Server) registerExperiment() {
	addTool(s, &mcp.Tool{Name: "experiment_run", Description: "Try something without consequences, in one call: forks the VM (its state now), copies build artifacts in (push), runs commands in the fork, and destroys it. Returns each command's exit code and output, the crash if there was one (crash_report, and a crash_collect archive) and the files the experiment left (files), as artifacts. The VM itself only pauses while it is forked: for a driver load, a registry change, an exploit, anything that may take the guest down. keep leaves the fork for a closer look. To repeat a run and count crashes: repro_run. Not for VMs with hv_syndbg or kd attached. A task."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in experimentIn) (*mcp.CallToolResult, *vmm.Task, error) {
			switch {
			case in.Shell != "" && len(in.Steps) > 0:
				return nil, nil, errors.New("give shell or steps, one of them")
			case in.Shell != "":
				in.Steps = []experimentStepIn{{Shell: in.Shell, TimeoutS: in.TimeoutS}}
			case len(in.Steps) > 64:
				return nil, nil, errors.New("at most 64 steps")
			}
			o := vmm.ExperimentOptions{Name: in.Name, Files: in.Files, KeepGoing: in.KeepGoing, Keep: in.Keep, CrashWait: time.Duration(capInt(in.CrashWaitS, 5, 600)) * time.Second,
				CrashMemory: in.CrashMemory, ModuleBuilds: in.ModuleBuilds, Note: in.Note, MaxBytes: capInt(in.MaxBytes, 32<<10, 1<<20)}
			for _, c := range in.Steps {
				o.Steps = append(o.Steps, vmm.ExperimentCommand{Shell: c.Shell, Path: c.Path, Args: c.Args, Timeout: time.Duration(capInt(c.TimeoutS, 60, 86400)) * time.Second})
			}
			for _, p := range in.Push {
				path, err := s.pushFile(p.BuildID, p.File)
				if err != nil {
					return nil, nil, err
				}
				if p.Dest == "" {
					return nil, nil, fmt.Errorf("push %s: give dest", p.File)
				}
				o.Push = append(o.Push, vmm.ExperimentPush{Src: path, Dest: p.Dest})
			}
			t, err := s.mgr.Experiment(ctx, in.VMID, o)
			if err != nil {
				return nil, nil, err
			}
			wait := bootCallWait
			if in.Wait != nil {
				wait = collectWait(in.Wait)
			}
			t, err = s.waitTask(ctx, t, wait)
			return nil, t, err
		})
}
