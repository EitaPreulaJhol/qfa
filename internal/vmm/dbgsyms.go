package vmm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"qfa/internal/pdb"
)

// Symbols of Windows modules for gdb, which does not read PDBs: qfa turns
// them into ELF symbol files, loaded where each module is.

// ModuleSymbols names a module, by one of Module, Image and PDB.
type ModuleSymbols struct {
	Module string // securekernel, nt or a loaded driver's file name
	Image  string // a PE image on the host (a driver build)
	PDB    string // the symbol server's <name>.pdb/<GUID><age>
	Base   uint64 // 0: where it is loaded
}

// DebugModule is a module gdb has symbols of.
type DebugModule struct {
	Name    string `json:"name"` // as in name!function
	Base    string `json:"base"`
	PDB     string `json:"pdb"`
	Symbols int    `json:"symbols"`
}

type debugModule struct {
	name   string
	base   uint64
	pdb    string
	file   string // the ELF file
	syms   []pdb.Symbol
	secure bool // in VTL1
}

const secureKernelName = "securekernel"

// debugModuleName is a module's name as debuggers write it.
func debugModuleName(file string) string {
	n := strings.ToLower(file[strings.LastIndexAny(file, `/\`)+1:])
	for _, ext := range []string{".sys", ".exe", ".dll", ".pdb"} {
		n = strings.TrimSuffix(n, ext)
	}
	if n == "ntoskrnl" || n == "ntkrnlmp" {
		return "nt"
	}
	return n
}

func checkModuleSymbols(vm *VM, list []ModuleSymbols) error {
	if vm.OS != "windows" {
		return errors.New("symbols are PDBs, of Windows modules; on Linux use kernel_build and module_builds")
	}
	if len(list) > 16 {
		return errors.New("symbols: at most 16 modules")
	}
	for _, x := range list {
		n := 0
		for _, s := range []string{x.Module, x.Image, x.PDB} {
			if s != "" {
				n++
			}
		}
		if n != 1 {
			return errors.New("symbols: give each one of module, build_id and pdb")
		}
		if x.PDB != "" && x.Base == 0 && debugModuleName(strings.Split(x.PDB, "/")[0]) != secureKernelName {
			return fmt.Errorf("symbols: %s needs the module's base", x.PDB)
		}
	}
	return nil
}

// debugModules finds the modules, and writes their symbols for gdb.
func (m *Manager) debugModules(ctx context.Context, vm *VM, list []ModuleSymbols) (out []*debugModule, notes []string, err error) {
	if len(list) == 0 {
		return nil, nil, nil
	}
	if m.cfg.SymCache == nil {
		return nil, nil, errors.New("this server has no symbol cache")
	}
	dir := filepath.Join(vm.RunDir(), "symbols")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	for _, x := range list {
		d := &debugModule{}
		o := SymLookupOptions{VM: vm.ID, Module: x.Module, Image: x.Image, PDB: x.PDB, Base: x.Base}
		what := path.Base(x.Module + x.Image + x.PDB)
		if x.PDB != "" {
			what = x.PDB
		}
		if n := debugModuleName(x.Module + strings.Split(x.PDB, "/")[0]); n == secureKernelName {
			d.secure = true
			if o.Base == 0 || o.PDB == "" {
				sk, more, err := m.findSecureKernel(ctx, vm)
				if err != nil {
					return nil, nil, fmt.Errorf("symbols of securekernel: %w", err)
				}
				notes = append(notes, more...)
				o.Module, o.PDB = "", sk.PDB
				if o.Base == 0 {
					if o.Base, err = strconv.ParseUint(sk.Base, 0, 64); err != nil {
						return nil, nil, err
					}
				}
			}
		} else if o.Module != "" && o.Module != "nt" && !strings.Contains(o.Module, ".") {
			o.Module += ".sys"
		}
		res := &SymLookupResult{}
		key, err := m.modulePDB(ctx, &o, res)
		if err != nil {
			return nil, nil, fmt.Errorf("symbols of %s: %w", what, err)
		}
		d.name = debugModuleName(res.Module)
		if x.Image != "" && o.Base == 0 {
			// A build says what the driver is, the guest where.
			g := SymLookupOptions{VM: vm.ID, Module: path.Base(x.Image)}
			k, err := m.guestModule(ctx, vm, &g, res)
			if err != nil {
				return nil, nil, fmt.Errorf("symbols of %s: %w", what, err)
			}
			if !strings.EqualFold(k, key) {
				return nil, nil, fmt.Errorf("symbols of %s: the guest's file is another build (its PDB is %s, the build's %s)", what, k, key)
			}
			o.Base = g.Base
		}
		if d.base = o.Base; d.base == 0 {
			why := "not loaded in the guest's kernel?"
			if len(res.Notes) > 0 {
				why = strings.Join(res.Notes, "; ")
			}
			return nil, nil, fmt.Errorf("symbols of %s: its address is not known (%s); give base", what, why)
		}
		d.pdb = key
		if err := m.writeDebugSymbols(ctx, d, dir); err != nil {
			return nil, nil, fmt.Errorf("symbols of %s: %w", what, err)
		}
		out = append(out, d)
	}
	return out, notes, nil
}

func (m *Manager) writeDebugSymbols(ctx context.Context, d *debugModule, dir string) error {
	f, done, err := m.openPDB(ctx, d.pdb)
	if err != nil {
		return err
	}
	defer done()
	b, err := f.ELF()
	if err != nil {
		return err
	}
	d.syms = f.Symbols()
	d.file = filepath.Join(dir, fmt.Sprintf("%s-%x", filepath.Base(d.name), d.base))
	return os.WriteFile(d.file, b, 0o644)
}

// load gives gdb the modules' symbols, in the place of a module's earlier ones.
func (d *Debugger) load(ctx context.Context, mods []*debugModule) error {
	for _, x := range mods {
		keep := d.mods[:0:0]
		for _, old := range d.mods {
			if old.name != x.name {
				keep = append(keep, old)
				continue
			}
			if _, err := d.s.Console(ctx, fmt.Sprintf("remove-symbol-file %q", old.file)); err != nil {
				return fmt.Errorf("replace the symbols of %s: %w", x.name, err)
			}
		}
		d.mods = keep
		if _, err := d.s.Console(ctx, fmt.Sprintf("add-symbol-file %q -o 0x%x", x.file, x.base)); err != nil {
			return fmt.Errorf("symbols of %s: gdb: %w", x.name, err)
		}
		d.mods = append(d.mods, x)
	}
	return nil
}

func (d *Debugger) modules() (out []DebugModule) {
	for _, x := range d.mods {
		out = append(out, DebugModule{Name: x.name, Base: fmt.Sprintf("0x%x", x.base), PDB: x.pdb, Symbols: len(x.syms)})
	}
	return out
}

// addDebugSymbols loads symbols into the gdb that is attached.
func (m *Manager) addDebugSymbols(ctx context.Context, vm *VM, dbg *Debugger, list []ModuleSymbols) (*AttachResult, error) {
	if dbg.s.Running() {
		return nil, errors.New("the target is running; dbg_interrupt it first")
	}
	for _, x := range list {
		if x.Base == 0 && debugModuleName(x.Module+strings.Split(x.PDB, "/")[0]) != secureKernelName {
			return nil, errors.New("the debugger holds the guest, whose agent cannot say where a module is: give base, or dbg_detach and attach with symbols")
		}
		if x.Module != "" && debugModuleName(x.Module) != secureKernelName {
			return nil, fmt.Errorf("the debugger holds the guest, so %s's file cannot be read for its PDB: give pdb or build_id with base, or dbg_detach and attach with symbols", x.Module)
		}
	}
	mods, notes, err := m.debugModules(ctx, vm, list)
	if err != nil {
		return nil, err
	}
	if err := dbg.load(ctx, mods); err != nil {
		return nil, err
	}
	res := &AttachResult{Debugger: *dbg, Modules: dbg.modules(), Stop: stopFrom(dbg.s.LastStop()), Messages: strings.Join(notes, "\n")}
	return res, nil
}

var (
	moduleSymRe = regexp.MustCompile(`^([\w.-]+)!(.+)$`)
	symOffsetRe = regexp.MustCompile(`^(.+)\+(0x[0-9a-fA-F]+|\d+)$`)
)

type debugSymbol struct {
	name   string // module!symbol[+offset]
	addr   uint64
	secure bool
}

// findDebugSymbol finds a breakpoint's place among the modules' symbols. A
// location without a module that none has is nil: gdb may know it.
func findDebugSymbol(mods []*debugModule, location string) (*debugSymbol, error) {
	mod, sym := "", strings.TrimSpace(location)
	if x := moduleSymRe.FindStringSubmatch(sym); x != nil {
		mod, sym = debugModuleName(x[1]), x[2]
	}
	var off uint64
	suffix := ""
	if x := symOffsetRe.FindStringSubmatch(sym); x != nil {
		v, err := strconv.ParseUint(x[2], 0, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", location, err)
		}
		sym, off, suffix = x[1], v, "+"+x[2]
	}
	known := mod == ""
	var found []debugSymbol
	for _, d := range mods {
		if mod != "" && d.name != mod {
			continue
		}
		known = true
		for _, s := range d.syms {
			if s.Name == sym {
				found = append(found, debugSymbol{d.name + "!" + s.Name + suffix, d.base + uint64(s.RVA) + off, d.secure})
			}
		}
	}
	switch {
	case !known:
		return nil, fmt.Errorf("no symbols of %s are loaded: dbg_attach with symbols [{\"module\":\"%s\"}]", mod, mod)
	case len(found) == 1:
		return &found[0], nil
	case len(found) > 1:
		var l []string
		for _, f := range found[:min(len(found), 8)] {
			l = append(l, fmt.Sprintf("%s at *0x%x", f.name, f.addr))
		}
		return nil, fmt.Errorf("%s: %d symbols have that name: %s", location, len(found), strings.Join(l, ", "))
	case mod != "":
		return nil, fmt.Errorf("%s has no symbol %s (sym_lookup finds names with * and ?)", mod, sym)
	}
	return nil, nil
}
