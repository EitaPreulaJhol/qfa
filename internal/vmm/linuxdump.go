package vmm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// LinuxDumpOptions configures LinuxDump.
type LinuxDumpOptions struct {
	// KernelBuild provides vmlinux. Defaults to the build the VM booted.
	KernelBuild string
	// ModuleDirs are module build artifact dirs; their .ko files give crash
	// and drgn the symbols of those modules.
	ModuleDirs []string
	// ModuleSrcs are the source trees of those builds (mounted as /work in
	// the build container), for source listings when qfa-server sees them.
	ModuleSrcs []string
	// Commands are crash commands (bt, log, ps, kmem -i, dis -l, struct...).
	Commands []string
	// Drgn is a drgn script (Python, with prog bound to the dump).
	Drgn string
	// New takes a fresh dump even if the VM already has one.
	New      bool
	MaxBytes int
	Timeout  time.Duration
}

// CrashOutput is one crash command and what it printed.
type CrashOutput struct {
	Command string `json:"command"`
	Output  string `json:"output"`
}

// LinuxDumpResult reports a Linux dump analysis.
type LinuxDumpResult struct {
	DumpFile    string   `json:"dump_file"`
	DumpBytes   int64    `json:"dump_bytes"`
	Taken       bool     `json:"taken"` // a new dump was written by this call
	DumpSeconds float64  `json:"dump_seconds,omitempty"`
	KernelBuild string   `json:"kernel_build"`
	Modules     []string `json:"modules,omitempty"` // module symbol files given to crash/drgn
	// Fault is the last "RIP: func+off" of the kernel log, resolved to a
	// source line (also for module init code, whose symbols crash's own
	// "mod -s" skips).
	Fault   *DumpFault    `json:"fault,omitempty"`
	Outputs []CrashOutput `json:"outputs,omitempty"`
	Drgn    string        `json:"drgn_output,omitempty"`
	Message string        `json:"message,omitempty"`
}

// DumpFault locates the crash recorded in the kernel log.
type DumpFault struct {
	RIP    string `json:"rip"`              // e.g. qfa_hello_init+0x76/0xff0 [qfa_hello]
	Line   string `json:"line,omitempty"`   // gdb's "info line" for it
	Source string `json:"source,omitempty"` // gdb's "list" around it
}

const linuxDumpExt = ".vmcore"

// LinuxDump writes an ELF dump of a Linux VM's memory (or reuses the last
// one) and analyzes it on the host with crash and/or drgn against the kernel
// build's vmlinux. The VM is only paused while QEMU writes the dump.
func (m *Manager) LinuxDump(ctx context.Context, id string, o LinuxDumpOptions) (*LinuxDumpResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS == "windows" {
		return nil, errors.New("Windows VM: use kd_dump")
	}
	kernel, err := m.kernelFor(ctx, vm, o.KernelBuild, false)
	if err != nil {
		return nil, err
	}
	o.KernelBuild = kernel.ID
	vmlinux := kernel.vmlinux()
	if o.MaxBytes <= 0 {
		o.MaxBytes = 64 << 10
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	if len(o.Commands) == 0 && o.Drgn == "" {
		o.Commands = []string{"sys", "bt", "log | tail -n 60"}
	}
	res := &LinuxDumpResult{KernelBuild: o.KernelBuild}
	dump := ""
	if !o.New {
		dump = latestDump(filepath.Join(vm.RunDir(), "dumps"), linuxDumpExt)
	}
	if dump == "" {
		file, _, d, err := m.dumpGuest(ctx, vm, "elf", linuxDumpExt)
		if err != nil {
			return nil, fmt.Errorf("dump: %w", err)
		}
		dump, res.Taken, res.DumpSeconds = file, true, d.Seconds()
	}
	res.DumpFile = dump
	if st, err := os.Stat(dump); err == nil {
		res.DumpBytes = st.Size()
	}
	var mods []string
	for _, d := range o.ModuleDirs {
		ko, _ := filepath.Glob(filepath.Join(d, "*.ko"))
		mods = append(mods, ko...)
	}
	sort.Strings(mods)
	res.Modules = mods

	actx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if len(o.Commands) > 0 {
		pre, fault := probeDump(actx, vm.RunDir(), vmlinux, dump, mods)
		for _, src := range o.ModuleSrcs {
			if st, err := os.Stat(src); err == nil && st.IsDir() {
				pre = append(pre, "gdb set substitute-path /work "+src)
				break // one /work mapping; good enough for the usual single module
			}
		}
		var post []string
		if fault != nil {
			res.Fault = fault
			loc := strings.SplitN(fault.RIP, "/", 2)[0]
			post = []string{"gdb info line *(" + loc + ")", "gdb list *(" + loc + ")"}
		}
		outs, err := runCrash(actx, vmlinux, dump, pre, o.Commands, post, o.MaxBytes)
		if fault != nil && len(outs) >= 2 && outs[len(outs)-2].Command == post[0] {
			fault.Line = outs[len(outs)-2].Output
			if src := outs[len(outs)-1].Output; !strings.Contains(src, "No such file") {
				fault.Source = src
			}
			outs = outs[:len(outs)-2]
		}
		if err != nil {
			res.Message = "crash: " + err.Error()
		}
		res.Outputs = outs
	}
	if o.Drgn != "" {
		script := filepath.Join(vm.RunDir(), "qfa_drgn_script.py")
		if err := os.WriteFile(script, []byte(o.Drgn), 0o644); err != nil {
			return nil, err
		}
		// What drgn imports by itself only when it is interactive. Errors
		// keep the script's own line numbers.
		out, err := runDrgn(actx, vm.RunDir(), vmlinux, dump, mods, fmt.Sprintf(drgnPrelude, script), o.MaxBytes)
		res.Drgn = out
		if err != nil {
			res.Message = strings.TrimSpace(res.Message + "\ndrgn: " + err.Error())
		}
	}
	return res, nil
}

func latestDump(dir, ext string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*"+ext))
	if len(files) == 0 {
		return ""
	}
	sort.Strings(files) // timestamped names
	return files[len(files)-1]
}

// crashMarker separates the outputs of the commands fed to one crash run.
const crashMarker = "@@qfa-crash-cmd@@"

var crashMarkerRe = regexp.MustCompile(`(?m)^` + crashMarker + ` (\d+)\s*$`)

// moduleName is the kernel's name for a .ko file (dashes become underscores).
func moduleName(ko string) string {
	return strings.ReplaceAll(strings.TrimSuffix(filepath.Base(ko), ".ko"), "-", "_")
}

// splitCrashOutput cuts a crash session's output at the markers into one
// entry per command. The first nPre commands are reported only when their
// output looks like an error. It returns nil when no marker was printed.
func splitCrashOutput(text string, cmds []string, nPre, per int) []CrashOutput {
	locs := crashMarkerRe.FindAllStringSubmatchIndex(text, -1)
	if len(locs) == 0 {
		return nil
	}
	res := []CrashOutput{}
	for k, loc := range locs {
		var i int
		fmt.Sscan(text[loc[2]:loc[3]], &i)
		if i >= len(cmds) {
			break
		}
		end := len(text)
		if k+1 < len(locs) {
			end = locs[k+1][0]
		}
		body := strings.TrimSpace(text[loc[1]:end])
		if i < nPre {
			lb := strings.ToLower(body)
			if !strings.Contains(lb, "error") && !strings.Contains(lb, "fail") && !strings.Contains(lb, "cannot") {
				continue
			}
		}
		res = append(res, CrashOutput{Command: cmds[i], Output: capText(body, per)})
	}
	return res
}

// probeDump reads the last faulting RIP from the dump's kernel log with drgn,
// and returns the crash commands loading the module symbols. (crash's own
// symbol table leaves module .init.text out, but its gdb resolves it, which
// is what the fault lookup uses.)
func probeDump(ctx context.Context, runDir, vmlinux, dump string, mods []string) ([]string, *DumpFault) {
	var pre []string
	for _, ko := range mods {
		pre = append(pre, fmt.Sprintf("mod -s %s %s", moduleName(ko), ko))
	}
	out, err := runDrgn(ctx, runDir, vmlinux, dump, nil, probeScript, 1<<20)
	if err != nil {
		return pre, nil
	}
	var fault *DumpFault
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "fault" {
			fault = &DumpFault{RIP: strings.Join(f[1:], " ")}
		}
	}
	return pre, fault
}

const drgnPrelude = `import drgn
from drgn import *
from drgn.helpers.common import *
from drgn.helpers.linux import *
exec(compile(open(%[1]q).read(), "script", "exec"))
`

const probeScript = `
import re
from drgn.helpers.linux.printk import get_dmesg
rips = re.findall(rb"RIP: [0-9a-f]{4}:([A-Za-z_][\w.]*\+0x[0-9a-f]+/0x[0-9a-f]+(?: \[\w+\])?)", get_dmesg(prog))
if rips:
    print("fault", rips[-1].decode())
`

// runCrash runs one batch crash session: the pre commands (reported only
// when they fail), then cmds and post, separated by markers echoed through
// crash's shell escape.
func runCrash(ctx context.Context, vmlinux, dump string, pre, cmds, post []string, maxBytes int) ([]CrashOutput, error) {
	var all []string
	all = append(all, pre...)
	all = append(all, cmds...)
	all = append(all, post...)
	var in strings.Builder
	for i, c := range all {
		if strings.ContainsAny(c, "\n\r") {
			return nil, fmt.Errorf("command %q spans lines", c)
		}
		fmt.Fprintf(&in, "!echo %s %d\n%s\n", crashMarker, i, c)
	}
	fmt.Fprintf(&in, "!echo %s %d\nquit\n", crashMarker, len(all))
	cmd := exec.CommandContext(ctx, "crash", "-s", "--no_scroll", vmlinux, dump)
	cmd.Stdin = strings.NewReader(in.String())
	cmd.Env = append(os.Environ(), "TERM=dumb", "CRASHPAGER=cat", "PAGER=cat")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	text := out.String()
	res := splitCrashOutput(text, all, len(pre), max(maxBytes/max(len(cmds), 1), 4096))
	if res == nil {
		// crash did not get to the commands (bad vmlinux/dump pairing...).
		return []CrashOutput{{Command: "crash", Output: capText(text, maxBytes)}}, err
	}
	if err != nil && ctx.Err() != nil {
		err = errors.New("timed out")
	} else if err != nil && len(res) > 0 {
		err = nil // crash exits non-zero after some failed commands; their output says why
	}
	return res, err
}

// runDrgn runs a drgn script against the dump.
func runDrgn(ctx context.Context, runDir, vmlinux, dump string, mods []string, script string, maxBytes int) (string, error) {
	f := filepath.Join(runDir, "qfa_drgn.py")
	if err := os.WriteFile(f, []byte(script), 0o644); err != nil {
		return "", err
	}
	args := []string{"-q", "-c", dump, "--no-default-symbols", "-s", vmlinux}
	for _, ko := range mods {
		args = append(args, "-s", ko)
	}
	args = append(args, f)
	cmd := exec.CommandContext(ctx, "drgn", args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		err = errors.New("timed out")
	}
	return capText(out.String(), maxBytes), err
}
