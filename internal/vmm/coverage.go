package vmm

import (
	"bufio"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CovOptions configures Coverage.
type CovOptions struct {
	Argv        []string // command run in the guest under KCOV (no shell)
	KernelBuild string
	ModuleDirs  []string // module build artifact dirs (.ko)
	ModuleSrcs  []string // their source dirs, for annotated listings
	// Filter keeps source files whose path matches (regexp); default:
	// the modules' files if module builds are given.
	Filter   string
	MaxFuncs int
	Timeout  time.Duration
}

// CovFile is the covered lines of one source file.
type CovFile struct {
	File  string `json:"file"`
	Lines string `json:"lines"` // e.g. "12-15,18"
	// Listing is the source with covered lines marked '>' (module files
	// whose source qfa can read).
	Listing string `json:"listing,omitempty"`
}

// CovFunc is a function and how many distinct coverage points it hit.
type CovFunc struct {
	Func   string `json:"func"`
	Points int    `json:"points"`
	Module string `json:"module,omitempty"`
}

// CovResult reports a coverage run.
type CovResult struct {
	ExitStatus int       `json:"exit_status"`
	Records    string    `json:"records,omitempty"`
	Points     int       `json:"points"` // distinct PCs
	Kernel     int       `json:"kernel_points"`
	Modules    []CovMod  `json:"modules,omitempty"`
	Unresolved int       `json:"unresolved_points,omitempty"`
	Functions  []CovFunc `json:"functions"`
	Files      []CovFile `json:"files"`
	Stderr     string    `json:"stderr,omitempty"`
	Message    string    `json:"message,omitempty"`
}

// CovMod counts a module's points.
type CovMod struct {
	Name   string `json:"name"`
	Points int    `json:"points"`
}

const kcovGuestPath = "/tmp/qfa-kcov"

// kcovHelper is where the server image keeps the static guest helper.
var kcovHelper = "/usr/local/lib/qfa/qfa-kcov"

// Coverage runs a command in a Linux guest with KCOV enabled for it and
// maps the kernel code it reached to functions and source lines, through
// the kernel build's vmlinux and the modules' .ko debug info. KCOV is per
// task: the command's own kernel work is recorded (its syscalls, faults,
// module init for insmod), not that of processes it forks or of other
// threads; run the program that does the work directly.
func (m *Manager) Coverage(ctx context.Context, id string, o CovOptions) (*CovResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS == "windows" {
		return nil, errors.New("KCOV coverage is for Linux guests")
	}
	if len(o.Argv) == 0 {
		return nil, errors.New("command: give the program and its arguments")
	}
	if o.KernelBuild == "" {
		o.KernelBuild = vm.Kernel
	}
	if err := m.checkCov(&o); err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Minute
	}
	helper, err := os.ReadFile(kcovHelper)
	if err != nil {
		return nil, fmt.Errorf("qfa-kcov helper missing from the server image: %w", err)
	}
	g := vm.QGA()
	if err := g.WriteFile(ctx, kcovGuestPath, helper); err != nil {
		return nil, fmt.Errorf("push qfa-kcov: %w", err)
	}
	if _, err := g.Exec(ctx, "/bin/chmod", []string{"755", kcovGuestPath}, nil, 4096); err != nil {
		return nil, err
	}
	ectx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	run, err := g.Exec(ectx, kcovGuestPath, append([]string{"--"}, o.Argv...), nil, 64<<20)
	if err != nil {
		return nil, fmt.Errorf("run under KCOV: %w (if the guest crashed, check events_wait)", err)
	}
	res := &CovResult{ExitStatus: -1, Stderr: lastLines(run.Stderr, 20)}
	var pcs []uint64
	sc := bufio.NewScanner(strings.NewReader(run.Stdout))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "status "):
			res.ExitStatus, _ = strconv.Atoi(strings.TrimPrefix(line, "status "))
		case strings.HasPrefix(line, "records "):
			res.Records = strings.TrimPrefix(line, "records ")
		default:
			if pc, err := strconv.ParseUint(line, 16, 64); err == nil {
				pcs = append(pcs, pc)
			}
		}
	}
	if res.Records == "" {
		return res, fmt.Errorf("qfa-kcov failed: %s", strings.TrimSpace(run.Stderr+run.Stdout))
	}
	m.resolveCov(ctx, vm, o, pcs, res)
	return res, nil
}

// checkCov checks what is needed to resolve coverage.
func (m *Manager) checkCov(o *CovOptions) error {
	if !kernelBuildRe.MatchString(o.KernelBuild) {
		return errors.New("the VM runs a distro kernel: boot a qfa kernel build made with preset fuzz (KCOV)")
	}
	if _, err := os.Stat(m.covVmlinux(*o)); err != nil {
		return fmt.Errorf("kernel build %s has no vmlinux", o.KernelBuild)
	}
	if _, err := regexp.Compile(o.Filter); err != nil {
		return fmt.Errorf("filter: %w", err)
	}
	if o.MaxFuncs <= 0 {
		o.MaxFuncs = 200
	}
	return nil
}

func (m *Manager) covVmlinux(o CovOptions) string {
	return filepath.Join(m.cfg.Root, "artifacts", "kernels", o.KernelBuild, "vmlinux")
}

// resolveCov fills res with the functions and lines that pcs are in.
func (m *Manager) resolveCov(ctx context.Context, vm *VM, o CovOptions, pcs []uint64, res *CovResult) {
	g, vmlinux := vm.QGA(), m.covVmlinux(o)
	var filter *regexp.Regexp
	if o.Filter != "" {
		filter = regexp.MustCompile(o.Filter) // checkCov
	}
	res.Points = len(pcs)

	// Module sections, as loaded: name -> section -> address.
	type modSec struct {
		ko, mod, sec string
		start, size  uint64
	}
	var secs []modSec
	srcOf := map[string]string{}
	for i, d := range o.ModuleDirs {
		kos, _ := filepath.Glob(filepath.Join(d, "*.ko"))
		for _, ko := range kos {
			name := moduleName(ko)
			if i < len(o.ModuleSrcs) {
				srcOf[name] = o.ModuleSrcs[i]
			}
			out, err := g.Exec(ctx, "/bin/sh", []string{"-c", "cd /sys/module/" + name + "/sections 2>/dev/null && for f in .*; do printf '%s %s\\n' \"$f\" \"$(cat \"$f\")\"; done"}, nil, 1<<16)
			if err != nil {
				continue
			}
			f, err := elf.Open(ko)
			if err != nil {
				continue
			}
			for _, l := range strings.Split(out.Stdout, "\n") {
				fs := strings.Fields(l)
				if len(fs) != 2 {
					continue
				}
				addr, err := strconv.ParseUint(strings.TrimPrefix(fs[1], "0x"), 16, 64)
				if err != nil || addr == 0 {
					continue
				}
				if s := f.Section(fs[0]); s != nil && s.Flags&elf.SHF_EXECINSTR != 0 {
					secs = append(secs, modSec{ko: ko, mod: name, sec: fs[0], start: addr, size: s.Size})
				}
			}
			f.Close()
		}
	}
	// Classify PCs.
	var kernelPCs []uint64
	modPCs := map[int][]uint64{} // index in secs -> offsets
	modCount := map[string]int{}
	for _, pc := range pcs {
		found := false
		for i, s := range secs {
			if pc >= s.start && pc < s.start+s.size {
				modPCs[i] = append(modPCs[i], pc-s.start)
				modCount[s.mod]++
				found = true
				break
			}
		}
		if !found {
			if pc >= 0xffffffff80000000 && pc < 0xffffffffa0000000 { // kernel text (no KASLR)
				kernelPCs = append(kernelPCs, pc)
			} else {
				res.Unresolved++ // other modules, or module init code freed after loading
			}
		}
	}
	res.Kernel = len(kernelPCs)
	for name, n := range modCount {
		res.Modules = append(res.Modules, CovMod{Name: name, Points: n})
	}
	sort.Slice(res.Modules, func(i, j int) bool { return res.Modules[i].Name < res.Modules[j].Name })

	funcs := map[string]*CovFunc{}
	lines := map[string]map[int]bool{}
	add := func(fn, loc, mod string) {
		if fn == "" || fn == "??" {
			return
		}
		file, ln := loc, 0
		if i := strings.LastIndexByte(loc, ':'); i > 0 {
			file = loc[:i]
			ln, _ = strconv.Atoi(strings.Fields(loc[i+1:] + " ")[0])
		}
		keep := filter == nil && mod != "" || filter != nil && filter.MatchString(file)
		if filter == nil && len(o.ModuleDirs) == 0 {
			keep = true
		}
		if !keep {
			return
		}
		k := mod + "!" + fn
		if funcs[k] == nil {
			funcs[k] = &CovFunc{Func: fn, Module: mod}
		}
		funcs[k].Points++
		if ln > 0 && file != "??" {
			if lines[file] == nil {
				lines[file] = map[int]bool{}
			}
			lines[file][ln] = true
		}
	}
	actx, acancel := context.WithTimeout(ctx, 10*time.Minute)
	defer acancel()
	if err := addr2line(actx, vmlinux, "", kernelPCs, func(fn, loc string) { add(fn, loc, "") }); err != nil {
		res.Message = "addr2line vmlinux: " + err.Error()
	}
	for i, offs := range modPCs {
		s := secs[i]
		if err := addr2line(actx, s.ko, s.sec, offs, func(fn, loc string) { add(fn, loc, s.mod) }); err != nil {
			res.Message = strings.TrimSpace(res.Message + "\naddr2line " + s.mod + ": " + err.Error())
		}
	}
	for _, f := range funcs {
		res.Functions = append(res.Functions, *f)
	}
	sort.Slice(res.Functions, func(i, j int) bool {
		a, b := res.Functions[i], res.Functions[j]
		if a.Points != b.Points {
			return a.Points > b.Points
		}
		return a.Func < b.Func
	})
	if len(res.Functions) > o.MaxFuncs {
		res.Message = strings.TrimSpace(res.Message + fmt.Sprintf("\n%d functions; showing the %d with most points (narrow with filter)", len(res.Functions), o.MaxFuncs))
		res.Functions = res.Functions[:o.MaxFuncs]
	}
	var files []string
	for f := range lines {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		cf := CovFile{File: f, Lines: lineRanges(lines[f])}
		cf.Listing = m.covListing(f, lines[f], srcOf)
		res.Files = append(res.Files, cf)
	}
	if len(res.Files) > 400 {
		res.Message = strings.TrimSpace(res.Message + fmt.Sprintf("\n%d files; showing 400 (narrow with filter)", len(res.Files)))
		res.Files = res.Files[:400]
	}
}

// addr2line resolves addresses (section offsets if section is set) to
// "function, file:line" pairs.
func addr2line(ctx context.Context, obj, section string, addrs []uint64, fn func(fn, loc string)) error {
	if len(addrs) == 0 {
		return nil
	}
	args := []string{"-f", "-e", obj}
	if section != "" {
		args = append(args, "-j", section)
	}
	cmd := exec.CommandContext(ctx, "addr2line", args...)
	var in strings.Builder
	for _, a := range addrs {
		fmt.Fprintf(&in, "%#x\n", a)
	}
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	if err != nil {
		return err
	}
	l := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	for i := 0; i+1 < len(l); i += 2 {
		fn(l[i], l[i+1])
	}
	return nil
}

// lineRanges formats a set of line numbers as "3-5,9".
func lineRanges(set map[int]bool) string {
	var ls []int
	for l := range set {
		ls = append(ls, l)
	}
	sort.Ints(ls)
	var b strings.Builder
	for i := 0; i < len(ls); {
		j := i
		for j+1 < len(ls) && ls[j+1] == ls[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		if i == j {
			fmt.Fprint(&b, ls[i])
		} else {
			fmt.Fprintf(&b, "%d-%d", ls[i], ls[j])
		}
		i = j + 1
	}
	return b.String()
}

// covListing returns a module source file with covered lines marked, when
// the file is in a module's source dir (module builds compile in /work).
func (m *Manager) covListing(file string, covered map[int]bool, srcOf map[string]string) string {
	rel, ok := strings.CutPrefix(file, "/work/")
	if !ok {
		return ""
	}
	for _, src := range srcOf {
		b, err := os.ReadFile(filepath.Join(src, filepath.FromSlash(rel)))
		if err != nil || len(b) > 256<<10 {
			continue
		}
		var out strings.Builder
		for i, l := range strings.Split(string(b), "\n") {
			mark := " "
			if covered[i+1] {
				mark = ">"
			}
			fmt.Fprintf(&out, "%s%5d  %s\n", mark, i+1, l)
		}
		return out.String()
	}
	return ""
}
