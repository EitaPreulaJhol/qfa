package main

import (
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"qfa/internal/modcmp"
	"qfa/internal/procstack"
)

const maxModule = 1 << 30

// moduleMain is "qfa-linhelper module PID OUT WHAT [NAME]" (module_dump): it
// compares the programs and libraries of a process with their files. WHAT is
// one of them, by name, path or an address in it, whose memory goes to OUT;
// or "-": all of them, without a dump.
func moduleMain(pidArg, out, what, name string) error {
	pid, _ := strconv.Atoi(pidArg)
	if name != "" {
		p, err := findProcess(name)
		if err != nil {
			return err
		}
		pid = p
	}
	r, err := checkProcess(pid, out, what)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

func checkProcess(pid int, out, what string) (*modcmp.Process, error) {
	mb, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, fmt.Errorf("no process %d", pid)
	}
	p := &proc{pid: pid, arch: procstack.AMD64, pages: map[uint64][]byte{}, maps: parseSmaps(mb)}
	if len(p.maps) == 0 {
		return nil, fmt.Errorf("process %d has no memory (a kernel thread or a zombie)", pid)
	}
	if p.mem, err = os.Open(fmt.Sprintf("/proc/%d/mem", pid)); err != nil {
		return nil, err
	}
	defer p.mem.Close()
	res := &modcmp.Process{PID: pid, Name: comm(pid)}
	sy := &symbols{p: p, mods: map[string]*module{}, lines: map[uint64]string{}}

	var starts []*mapping // of modules with code
	for i := range p.maps {
		m := &p.maps[i]
		if m.perms[2] != 'x' || m.path == "[vsyscall]" {
			continue
		}
		if mod := p.module(m.start); mod != nil && p.isELF(mod.start) {
			if !slices.Contains(starts, mod) {
				starts = append(starts, mod)
			}
			continue
		}
		if len(res.Regions) == modcmp.MaxRegions {
			res.Notes = append(res.Notes, fmt.Sprintf("the first %d regions of code without a module", modcmp.MaxRegions))
			break
		}
		b, _ := p.memory(m.start, 16)
		kind := m.path
		if kind == "" {
			kind = "anonymous"
		}
		res.Regions = append(res.Regions, modcmp.Region{Addr: m.start, Size: m.end - m.start, Prot: m.perms, Kind: kind,
			Image: string(b[:4]) == "\x7fELF" || string(b[:2]) == "MZ", Start: hex.EncodeToString(b)})
	}
	if what != "-" {
		m, raw, err := p.pickModule(starts, what)
		if err != nil {
			return nil, err
		}
		if raw != nil { // memory without a module
			b, _ := p.memory(raw.start, int(min(raw.end-raw.start, maxModule)))
			res.Dumped = fmt.Sprintf("%s-%d-%x.bin", res.Name, pid, raw.start)
			return res, os.WriteFile(out, b, 0o600)
		}
		starts, res.Regions = []*mapping{m}, nil
	}
	for _, m := range starts {
		if m.path == "[vdso]" {
			continue
		}
		x := modcmp.Module{Name: filepath.Base(strings.TrimSuffix(m.path, " (deleted)")), Path: m.path, Base: m.start}
		for _, o := range p.maps {
			if o.path == m.path {
				x.Size = max(x.Size, o.end-m.start)
			}
		}
		file, err := p.moduleFile(m)
		if err == nil {
			x.Report, err = modcmp.CompareELF(file, sy.load(m).bias, p.memory)
		}
		if err != nil {
			x.Error = err.Error()
		} else {
			for i := range x.Patches {
				if t := x.Patches[i].Target; t != 0 {
					if to := sy.name(t); to != "" {
						x.Patches[i].Meaning += " " + to
					}
				}
			}
		}
		if what != "-" {
			b, derr := modcmp.DumpELF(file, sy.load(m).bias, p.memory)
			if derr != nil { // no file to put it into
				b, _ = p.memory(m.start, int(min(x.Size, maxModule)))
				res.Notes = append(res.Notes, "the dump is the memory as it is, for want of a file: "+derr.Error())
			}
			res.Dumped = x.Name
			if err := os.WriteFile(out, b, 0o600); err != nil {
				return nil, err
			}
		}
		res.Modules = append(res.Modules, x)
	}
	return res, nil
}

func (s *symbols) name(at uint64) string {
	f := procstack.Frame{PC: at, Exact: true}
	s.resolve(&f)
	switch {
	case f.Module == "":
		return ""
	case f.Func != "":
		return "= " + f.Func + f.Offset + " (" + f.Module + ")"
	}
	return "= " + f.Module + f.Offset
}

func (p *proc) isELF(at uint64) bool {
	b, _ := p.memory(at, 4)
	return string(b) == "\x7fELF"
}

// memory reads what it can of a range.
func (p *proc) memory(addr uint64, n int) ([]byte, func(i int) bool) {
	b := make([]byte, n)
	if _, err := p.mem.ReadAt(b, int64(addr)); err == nil {
		return b, nil
	}
	missing := map[uint64]bool{}
	for at := addr; at < addr+uint64(n); {
		end := min(at&^(page-1)+page, addr+uint64(n))
		if _, err := p.mem.ReadAt(b[at-addr:end-addr], int64(at)); err != nil {
			missing[at/page] = true
		}
		at = end
	}
	return b, func(i int) bool { return !missing[(addr+uint64(i))/page] }
}

func (p *proc) pickModule(mods []*mapping, what string) (m, raw *mapping, err error) {
	if a, ok := strings.CutPrefix(what, "0x"); ok {
		at, err := strconv.ParseUint(a, 16, 64)
		i := p.find(at)
		if err != nil || i < 0 {
			return nil, nil, fmt.Errorf("nothing is mapped at %s", what)
		}
		if m := p.module(at); m != nil && p.isELF(m.start) && m.path != "[vdso]" {
			return m, nil, nil
		}
		return nil, &p.maps[i], nil
	}
	var names []string
	for _, x := range mods {
		path := strings.TrimSuffix(x.path, " (deleted)")
		if path == what || filepath.Base(path) == what {
			return x, nil, nil
		}
		names = append(names, filepath.Base(path))
	}
	return nil, nil, fmt.Errorf("the process has no module %q; it has: %s", what, strings.Join(names, ", "))
}

// moduleFile reads the file that m is mapped from, the very one.
func (p *proc) moduleFile(m *mapping) ([]byte, error) {
	read := func(path string) ([]byte, error) {
		st, err := os.Stat(path)
		if err == nil && st.Size() > maxModule {
			err = errors.New("the file is too large")
		}
		if err != nil {
			return nil, err
		}
		return os.ReadFile(path)
	}
	b, err := read(fmt.Sprintf("/proc/%d/map_files/%x-%x", p.pid, m.start, m.end))
	if err != nil {
		b, err = read(fmt.Sprintf("/proc/%d/root%s", p.pid, strings.TrimSuffix(m.path, " (deleted)")))
	}
	return b, err
}

// kmoduleMain is "qfa-linhelper kmodule MODULE FILE OUT" (module_dump): where
// a kernel module is, with its file, uncompressed, in OUT. FILE "-": the one
// in /lib/modules.
func kmoduleMain(name, file, out string) error {
	name = strings.ReplaceAll(strings.TrimSuffix(name, ".ko"), "-", "_")
	r := modcmp.KernelModule{Name: name, Sections: map[string]uint64{}}
	b, err := os.ReadFile("/proc/modules")
	if err != nil {
		return err
	}
	var loaded []string
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) >= 6 {
			loaded = append(loaded, f[0])
			if f[0] == name {
				r.Size, _ = strconv.ParseUint(f[1], 10, 64)
				r.Base, _ = strconv.ParseUint(f[5], 0, 64)
			}
		}
	}
	if !slices.Contains(loaded, name) {
		slices.Sort(loaded)
		return fmt.Errorf("no module %q is loaded (built into the kernel?); these are: %s", name, strings.Join(loaded, ", "))
	}
	if r.Base == 0 {
		return errors.New("the guest hides kernel addresses (kernel.kptr_restrict=2, lockdown)")
	}
	dir := "/sys/module/" + name
	ents, _ := os.ReadDir(dir + "/sections")
	for _, e := range ents {
		if b, err := os.ReadFile(dir + "/sections/" + e.Name()); err == nil {
			r.Sections[e.Name()], _ = strconv.ParseUint(strings.TrimSpace(string(b)), 0, 64)
		}
	}
	if b, err := os.ReadFile(dir + "/notes/.note.gnu.build-id"); err == nil && len(b) > 16 {
		r.BuildID = hex.EncodeToString(b[16:])
	}
	if file == "-" {
		file = ""
		var u unix.Utsname
		_ = unix.Uname(&u)
		_ = filepath.WalkDir("/lib/modules/"+unix.ByteSliceToString(u.Release[:])+"/", func(p string, d fs.DirEntry, err error) error {
			base, _, ok := strings.Cut(filepath.Base(p), ".ko")
			if err == nil && ok && !d.IsDir() && strings.ReplaceAll(base, "-", "_") == name {
				file = p
				return fs.SkipAll
			}
			return nil
		})
	}
	if file != "" {
		r.Path = file
		if r.FileSize, err = unpack(file, out); err != nil {
			r.Note, r.FileSize = "its file cannot be read: "+err.Error(), 0
		}
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

// unpack copies a module's file, uncompressed.
func unpack(file, out string) (int64, error) {
	in, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	w, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer w.Close()
	var r io.Reader = in
	switch filepath.Ext(file) {
	case ".gz":
		if r, err = gzip.NewReader(in); err != nil {
			return 0, err
		}
	case ".xz", ".zst":
		tool := map[string]string{".xz": "xz", ".zst": "zstd"}[filepath.Ext(file)]
		cmd := exec.Command(tool, "-dc", file)
		cmd.Stdout = w
		if err := cmd.Run(); err != nil {
			return 0, fmt.Errorf("%s: %w", tool, err)
		}
		st, err := w.Stat()
		return st.Size(), err
	}
	return io.Copy(w, io.LimitReader(r, maxModule))
}
