package vmm

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// VolOptions configures Volatility.
type VolOptions struct {
	// Plugins are Volatility 3 plugin invocations, e.g. "windows.pslist"
	// or "linux.lsmod", optionally followed by plugin arguments
	// ("windows.handles --pid 4").
	Plugins     []string
	KernelBuild string // Linux: kernel build whose vmlinux provides the symbols
	New         bool   // take a new dump even if one exists
	Renderer    string // quick (default), json, csv, pretty
	MaxBytes    int    // per plugin output
	Timeout     time.Duration
}

// VolResult reports a Volatility run.
type VolResult struct {
	DumpFile    string        `json:"dump_file"`
	DumpBytes   int64         `json:"dump_bytes"`
	Taken       bool          `json:"taken"`
	DumpSeconds float64       `json:"dump_seconds,omitempty"`
	Symbols     string        `json:"symbols,omitempty"`
	Outputs     []CrashOutput `json:"outputs"`
	Message     string        `json:"message,omitempty"`
	Note        string        `json:"note,omitempty"`
}

var (
	volPluginRe = regexp.MustCompile(`^(windows|linux|mac|layerwriter|timeliner|banners|isfinfo|frameworkinfo|regexscan|yarascan|vmscan)(\.[a-z0-9_]+)*$`)
	volArgRe    = regexp.MustCompile(`^[A-Za-z0-9_.,:=/\\*+-]+$`)
	volRenderRe = regexp.MustCompile(`^(quick|json|jsonl|csv|pretty)$`)
)

// Volatility runs Volatility 3 plugins over a memory dump of a VM: the
// latest one (kd_dump's for Windows, linux_dump's for Linux) or a new one.
// Windows symbols come from Microsoft's symbol server (cached under the qfa
// data dir); Linux symbols are generated once per kernel build from its
// vmlinux with dwarf2json.
func (m *Manager) Volatility(ctx context.Context, id string, o VolOptions) (*VolResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if len(o.Plugins) == 0 {
		return nil, errors.New("plugins: give at least one, e.g. windows.pslist or linux.pslist")
	}
	var argv [][]string
	for _, p := range o.Plugins {
		f := strings.Fields(p)
		if len(f) == 0 || !volPluginRe.MatchString(f[0]) {
			return nil, fmt.Errorf("invalid plugin %q", p)
		}
		for _, a := range f[1:] {
			if !volArgRe.MatchString(a) {
				return nil, fmt.Errorf("invalid plugin argument %q", a)
			}
		}
		argv = append(argv, f)
	}
	if o.Renderer == "" {
		o.Renderer = "quick"
	}
	if !volRenderRe.MatchString(o.Renderer) {
		return nil, fmt.Errorf("invalid renderer %q", o.Renderer)
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 64 << 10
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Minute
	}
	volDir := filepath.Join(m.cfg.Root, "volatility")
	for _, d := range []string{"symbols", "cache"} {
		if err := os.MkdirAll(filepath.Join(volDir, d), 0o755); err != nil {
			return nil, err
		}
	}
	args := []string{"-q", "--cache-path", filepath.Join(volDir, "cache"), "-r", o.Renderer}
	res := &VolResult{}

	format, ext := "elf", linuxDumpExt
	if vm.OS == "windows" {
		format, ext = "win-dmp", ".dmp"
		args = append(args, "-s", filepath.Join(volDir, "symbols"))
		res.Symbols = "Microsoft symbol server (cached in " + filepath.Join(volDir, "cache", "symbols") + ")"
	} else {
		kernel, err := m.kernelFor(ctx, vm, o.KernelBuild, false)
		if err != nil {
			return nil, err
		}
		o.KernelBuild = kernel.ID
		symDir, err := m.linuxISF(ctx, o.KernelBuild)
		if err != nil {
			return nil, err
		}
		args = append(args, "--offline", "-s", symDir)
		res.Symbols = "kernel build " + o.KernelBuild + " (dwarf2json)"
		if n, err := m.pagingDepth(ctx, vm); err == nil && n == 5 {
			res.Note = "this guest's page tables have 5 levels, which Volatility cannot follow: expect empty results. Boot it with no5lvl on its kernel's command line, or use linux_dump"
		}
	}
	dump := ""
	if !o.New {
		dump = latestDump(filepath.Join(vm.RunDir(), "dumps"), ext)
	}
	if dump == "" {
		file, _, d, err := m.dumpGuest(ctx, vm, format, ext)
		if err != nil {
			return nil, fmt.Errorf("dump: %w", err)
		}
		dump, res.Taken, res.DumpSeconds = file, true, d.Seconds()
	}
	res.DumpFile = dump
	if st, err := os.Stat(dump); err == nil {
		res.DumpBytes = st.Size()
	}
	args = append(args, "-f", dump)

	actx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	for _, a := range argv {
		cmd := exec.CommandContext(actx, "vol", append(append([]string{}, args...), a...)...)
		cmd.Dir = volDir
		var out bytes.Buffer
		cmd.Stdout = &capWriter{b: &out, max: o.MaxBytes}
		cmd.Stderr = cmd.Stdout
		err := cmd.Run()
		text := out.String()
		if err != nil {
			text = strings.TrimSpace(text + "\n[vol: " + err.Error() + "]")
		}
		res.Outputs = append(res.Outputs, CrashOutput{Command: strings.Join(a, " "), Output: text})
		if actx.Err() != nil {
			res.Message = "timed out"
			break
		}
	}
	return res, nil
}

// capWriter keeps the first max bytes written to it.
type capWriter struct {
	b         *bytes.Buffer
	max       int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.b.Len(); room > 0 {
		if len(p) > room {
			w.b.Write(p[:room])
			w.b.WriteString("\n[... output truncated]")
			w.truncated = true
		} else {
			w.b.Write(p)
		}
	}
	return len(p), nil
}

// linuxISF returns a Volatility symbol directory for a kernel build,
// generating its ISF from vmlinux and System.map with dwarf2json the first
// time (a minute or two for a debug kernel).
func (m *Manager) linuxISF(ctx context.Context, build string) (string, error) {
	kdir := m.kernelDir(build)
	symDir := filepath.Join(kdir, "volatility")
	isf := filepath.Join(symDir, "linux", "vmlinux-"+build+".json.gz")
	if _, err := os.Stat(isf); err == nil {
		return symDir, nil
	}
	vmlinux := filepath.Join(kdir, "vmlinux")
	if _, err := os.Stat(vmlinux); err != nil {
		return "", fmt.Errorf("kernel build %s has no vmlinux", build)
	}
	if err := os.MkdirAll(filepath.Dir(isf), 0o755); err != nil {
		return "", err
	}
	args := []string{"linux", "--elf", vmlinux}
	if _, err := os.Stat(filepath.Join(kdir, "System.map")); err == nil {
		args = append(args, "--system-map", filepath.Join(kdir, "System.map"))
	}
	tmp := isf + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	zw := gzip.NewWriter(f)
	cmd := exec.CommandContext(ctx, "dwarf2json", args...)
	cmd.Stdout = zw
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	start := time.Now()
	err = cmd.Run()
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("dwarf2json: %v: %s", err, lastLines(stderr.String(), 5))
	}
	m.cfg.Log.Info("volatility symbols generated", "kernel", build, "secs", time.Since(start).Seconds())
	return symDir, os.Rename(tmp, isf)
}

var _ io.Writer = (*capWriter)(nil)
