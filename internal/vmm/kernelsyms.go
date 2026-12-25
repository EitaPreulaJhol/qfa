package vmm

import (
	"bufio"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"qfa/internal/debuginfo"
)

// kernel_symbols: the vmlinux of kernels that qfa did not build, kept in
// Root/debuginfo/<first 8 digits of the build ID>, an ID that kernel_build
// takes as well. Which of them a VM runs is read from its memory, so that it
// works for a guest that hangs, and without an agent.

// KernelSymbols describes a distribution kernel's symbols.
type KernelSymbols struct {
	ID string `json:"kernel_build"` // what tools take as kernel_build
	debuginfo.Kernel
	Release string    `json:"release,omitempty"`
	Distro  string    `json:"distro,omitempty"`
	Source  string    `json:"source,omitempty"`
	Bytes   int64     `json:"bytes"`
	Fetched time.Time `json:"fetched"`
	Used    time.Time `json:"used"`
	Cached  bool      `json:"cached,omitempty"` // was here already
	KASLR   string    `json:"kaslr_offset,omitempty"`
	Path    string    `json:"path"`
}

// KernelSymbolsOptions configures FetchKernelSymbols.
type KernelSymbolsOptions struct {
	BuildID string // instead of asking the guest
}

var errNoKernelSymbols = errors.New("the VM runs a kernel that qfa did not build, and its symbols are not here: kernel_symbols fetches them (or boot a qfa kernel build)")

func (m *Manager) debuginfoDir() string { return filepath.Join(m.cfg.Root, "debuginfo") }

// kernelDir is where a kernel's vmlinux and System.map are.
func (m *Manager) kernelDir(id string) string {
	d := filepath.Join(m.cfg.Root, "artifacts", "kernels", id)
	if _, err := os.Stat(d); err != nil {
		if s := filepath.Join(m.debuginfoDir(), id); fileExists(filepath.Join(s, "info.json")) {
			return s
		}
	}
	return d
}

// KernelSymbolsList lists what was fetched, the last used first.
func (m *Manager) KernelSymbolsList() []KernelSymbols {
	files, _ := filepath.Glob(filepath.Join(m.debuginfoDir(), "*", "info.json"))
	out := []KernelSymbols{}
	for _, f := range files {
		k, err := readKernelSymbols(f)
		if err == nil {
			out = append(out, *k)
		}
	}
	slices.SortFunc(out, func(a, b KernelSymbols) int { return cmp.Or(b.Used.Compare(a.Used), strings.Compare(a.ID, b.ID)) })
	return out
}

func readKernelSymbols(info string) (*KernelSymbols, error) {
	b, err := os.ReadFile(info)
	if err != nil {
		return nil, err
	}
	k := &KernelSymbols{}
	if err := json.Unmarshal(b, k); err != nil {
		return nil, err
	}
	dir := filepath.Dir(info)
	k.ID, k.Path = filepath.Base(dir), filepath.Join(dir, "vmlinux")
	if !kernelBuildRe.MatchString(k.ID) {
		return nil, errors.New("not a build ID")
	}
	k.Used = k.Fetched
	if st, err := os.Stat(info); err == nil && st.ModTime().After(k.Used) {
		k.Used = st.ModTime().UTC()
	}
	return k, nil
}

// RemoveKernelSymbols deletes a kernel's symbols.
func (m *Manager) RemoveKernelSymbols(id string) error {
	dir := filepath.Join(m.debuginfoDir(), id)
	if !kernelBuildRe.MatchString(id) || !fileExists(filepath.Join(dir, "info.json")) {
		return fmt.Errorf("no kernel symbols %q", id)
	}
	return os.RemoveAll(dir)
}

// kernelRef is the vmlinux to use for a VM.
type kernelRef struct {
	ID     string
	Dir    string
	Offset uint64 // KASLR's
	Distro bool   // not built by qfa
	perCPU bool   // see debuginfo.Kernel
}

func (k *kernelRef) vmlinux() string { return filepath.Join(k.Dir, "vmlinux") }

// kernelFor finds a VM's kernel: the given one, the build it booted, or that
// of the fetched ones which is in its memory. located: Offset is needed, so
// the kernel must be running now.
func (m *Manager) kernelFor(ctx context.Context, vm *VM, build string, located bool) (*kernelRef, error) {
	id := firstNonEmpty(build, vm.Kernel)
	if id == "" {
		k, err := m.runningKernel(ctx, vm, "")
		if err != nil {
			return nil, err
		}
		if k == nil {
			return nil, errNoKernelSymbols
		}
		return k, nil
	}
	if !kernelBuildRe.MatchString(id) {
		return nil, fmt.Errorf("invalid kernel build id %q", id)
	}
	k := &kernelRef{ID: id, Dir: m.kernelDir(id)}
	k.Distro = filepath.Dir(k.Dir) == m.debuginfoDir()
	if !fileExists(k.vmlinux()) {
		return nil, fmt.Errorf("kernel build %s has no vmlinux", id)
	}
	if !k.Distro || !located {
		return k, nil
	}
	r, err := m.runningKernel(ctx, vm, id)
	if err == nil && r == nil {
		err = fmt.Errorf("the VM does not run the kernel of the symbols %s", id)
	}
	return r, err
}

var (
	hmpCPURe = regexp.MustCompile(`(?m)^CPU#\d+`)
	hmpIDTRe = regexp.MustCompile(`(?m)^IDT=\s*([0-9a-fA-F]+)`)
)

// runningKernel tells which of the fetched kernels (or: whether the one
// given) the VM runs, and where. Without KASLR's offset nothing in memory can
// be found by name; the handler of divide errors, to which the interrupt
// table points, gives it. That the build ID is where the offset then puts it
// proves both. nil: none of them.
func (m *Manager) runningKernel(ctx context.Context, vm *VM, only string) (*kernelRef, error) {
	list := m.KernelSymbolsList()
	if only != "" {
		list = slices.DeleteFunc(list, func(k KernelSymbols) bool { return k.ID != only })
	}
	if vm.OS == "windows" || len(list) == 0 {
		return nil, nil
	}
	regs, err := registers(ctx, vm)
	if err != nil {
		return nil, err
	}
	pt, err := m.pageTables(ctx, vm)
	if err != nil {
		return nil, err
	}
	for _, cpu := range splitCPUs(regs) {
		idt, cr3 := hexMatch(hmpIDTRe, cpu), hexMatch(hmpCR3Re, cpu)
		if idt == 0 || cr3 == 0 {
			continue
		}
		// In user mode, page table isolation leaves the kernel out of the
		// tables; its own are the page before.
		for _, c := range []uint64{cr3, cr3 &^ 0x1000} {
			gate, err := pt.read(c, idt, 16)
			if err != nil {
				continue
			}
			handler, err := debuginfo.IDTHandler(gate)
			if err != nil {
				continue
			}
			for _, k := range list {
				off, ok := k.Offset(handler)
				if !ok {
					continue
				}
				notes, err := pt.read(c, k.NotesAddr+off, int(k.NotesSize))
				if err != nil || debuginfo.NoteBuildID(notes) != k.BuildID {
					continue
				}
				dir := filepath.Dir(k.Path)
				now := time.Now()
				_ = os.Chtimes(filepath.Join(dir, "info.json"), now, now) // for gc
				return &kernelRef{ID: k.ID, Dir: dir, Offset: off, Distro: true, perCPU: k.PerCPU}, nil
			}
		}
	}
	return nil, nil
}

func splitCPUs(regs string) []string {
	at := hmpCPURe.FindAllStringIndex(regs, -1)
	if at == nil {
		return []string{regs}
	}
	var out []string
	for i, x := range at {
		end := len(regs)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		out = append(out, regs[x[0]:end])
	}
	return out
}

func hexMatch(re *regexp.Regexp, s string) uint64 {
	if mm := re.FindStringSubmatch(s); mm != nil {
		v, _ := strconv.ParseUint(mm[1], 16, 64)
		return v
	}
	return 0
}

// guestKernelScript tells a guest's kernel and the package it is from.
const guestKernelScript = `r=$(uname -r); echo "release=$r"
echo "distro=$(. /etc/os-release 2>/dev/null; echo "$ID")"
echo "notes=$(od -An -v -tx1 /sys/kernel/notes | tr -d ' \n')"
for p in linux-modules-$r linux-image-$r linux-image-unsigned-$r; do
  dpkg-query -W -f 'package=${Version}\n' "$p" 2>/dev/null | grep '=[0-9]' && break
done; :`

func parseGuestKernel(out string) (g debuginfo.Guest) {
	for l := range strings.Lines(out) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "release":
			g.Release = v
		case "distro":
			g.Distro = v
		case "notes":
			b, _ := hex.DecodeString(v)
			g.BuildID = debuginfo.NoteBuildID(b)
		case "package":
			g.Version = v
		}
	}
	return g
}

// FetchKernelSymbols gets the symbols of the kernel a Linux guest runs.
func (m *Manager) FetchKernelSymbols(ctx context.Context, id string, o KernelSymbolsOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	switch {
	case vm.OS == "windows":
		return nil, errors.New("Windows VM: symbols come from Microsoft's server by themselves (sym_lookup)")
	case vm.Kernel != "":
		return nil, fmt.Errorf("the VM boots qfa's kernel build %s, whose symbols are here already", vm.Kernel)
	case o.BuildID != "" && !debuginfo.BuildIDRe.MatchString(o.BuildID):
		return nil, errors.New("build_id: the hexadecimal digits of the kernel's GNU build ID")
	}
	return m.StartTask(ctx, "kernel_symbols", id, "Kernel symbols of "+firstNonEmpty(vm.Name, id), func(ctx context.Context, t *TaskRun) (any, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Hour)
		defer cancel()
		k, err := m.fetchKernelSymbols(ctx, vm, o, t)
		if err != nil {
			return nil, err
		}
		if r, err := m.runningKernel(ctx, vm, k.ID); err == nil && r != nil {
			k.KASLR = fmt.Sprintf("0x%x", r.Offset)
		}
		return k, nil
	}), nil
}

func (m *Manager) fetchKernelSymbols(ctx context.Context, vm *VM, o KernelSymbolsOptions, t *TaskRun) (*KernelSymbols, error) {
	g := debuginfo.Guest{BuildID: o.BuildID}
	if o.BuildID == "" {
		if k, err := m.runningKernel(ctx, vm, ""); err == nil && k != nil {
			return m.cachedSymbols(k.ID)
		}
		actx, cancel := context.WithTimeout(ctx, 30*time.Second)
		r, err := vm.QGA().Exec(actx, "/bin/sh", []string{"-c", guestKernelScript}, nil, 256<<10)
		cancel()
		if err := guestOK(r, err); err != nil {
			return nil, fmt.Errorf("asking the guest for its kernel (without an agent, pass build_id): %w", err)
		}
		if g = parseGuestKernel(r.Stdout); g.BuildID == "" {
			return nil, errors.New("the guest's kernel has no build ID (/sys/kernel/notes)")
		}
	}
	t.Logf("kernel %s, build ID %s", firstNonEmpty(g.Release, "?"), g.BuildID)
	m.debuginfoMu.Lock()
	defer m.debuginfoMu.Unlock()
	id := g.BuildID[:8]
	if k, err := m.cachedSymbols(id); err == nil && k.BuildID == g.BuildID {
		return k, nil
	}
	if slices.Equal(m.cfg.Debuginfod, []string{"off"}) {
		return nil, errors.New("fetching symbols is turned off on this server (QFA_DEBUGINFOD_URLS=off)")
	}
	if err := m.checkDisk(3<<30, "kernel symbols"); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.debuginfoDir(), 0o755); err != nil {
		return nil, err
	}
	old, _ := filepath.Glob(filepath.Join(m.debuginfoDir(), ".tmp-*")) // of a server that was stopped
	for _, d := range old {
		_ = os.RemoveAll(d)
	}
	tmp, err := os.MkdirTemp(m.debuginfoDir(), ".tmp-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return nil, err
	}
	file := filepath.Join(tmp, "vmlinux")
	var tried []string
	for _, s := range debuginfo.Sources(g, m.cfg.Debuginfod) {
		at := s.URL
		if s.Lookup != "" {
			at = s.Lookup
		}
		t.Logf("trying %s", at)
		err := debuginfo.Fetch(ctx, s, file, func(done, total int64) {
			if total > 0 {
				t.SetProgress(0.9 * min(float64(done)/float64(total), 1))
			}
		})
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var k *debuginfo.Kernel
		if err == nil {
			k, err = inspectKernel(tmp)
		}
		if err == nil && k.BuildID != g.BuildID {
			err = fmt.Errorf("another build, %s", k.BuildID)
		}
		if err != nil {
			t.Logf("  %v", err)
			tried = append(tried, at+": "+err.Error())
			continue
		}
		st, err := os.Stat(file)
		if err != nil {
			return nil, err
		}
		ks := KernelSymbols{Kernel: *k, Release: g.Release, Distro: g.Distro, Source: at, Bytes: st.Size(), Fetched: time.Now().UTC()}
		b, _ := json.MarshalIndent(ks, "", "  ")
		if err := os.WriteFile(filepath.Join(tmp, "info.json"), b, 0o644); err != nil {
			return nil, err
		}
		dir := filepath.Join(m.debuginfoDir(), id)
		if err := os.RemoveAll(dir); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, dir); err != nil {
			return nil, err
		}
		return readKernelSymbols(filepath.Join(dir, "info.json"))
	}
	return nil, fmt.Errorf("no symbols found for kernel %s (build ID %s):\n%s", g.Release, g.BuildID, strings.Join(tried, "\n"))
}

func (m *Manager) cachedSymbols(id string) (*KernelSymbols, error) {
	k, err := readKernelSymbols(filepath.Join(m.debuginfoDir(), id, "info.json"))
	if err == nil {
		k.Cached = true
	}
	return k, err
}

// inspectKernel reads dir's vmlinux and writes its System.map.
func inspectKernel(dir string) (*debuginfo.Kernel, error) {
	f, err := os.Create(filepath.Join(dir, "System.map"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	k, err := debuginfo.Inspect(filepath.Join(dir, "vmlinux"), w)
	if err == nil {
		err = w.Flush()
	}
	return k, err
}
