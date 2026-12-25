package vmm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"qfa/internal/pdb"
	"qfa/internal/symcache"
)

// sym_lookup: names, addresses and source lines of a Windows module from
// its PDB, without a debugger. The PDB comes through the symbol cache.

// SymLookupOptions names the module one way, and what to look up.
type SymLookupOptions struct {
	VM         string // with Module
	Module     string // a guest path, or a file name in System32 or its drivers
	ArtifactID string // a collected PE image
	Image      string // a PE image on the host (a driver build)
	PDB        string // the symbol server's <name>.pdb/<GUID><age>
	Base       uint64 // the module's address (0: the loaded one, if known)
	Queries    []string
	Limit      int
}

// SymMatch is a symbol found.
type SymMatch struct {
	Query  string `json:"query"`
	Name   string `json:"name,omitempty"`
	Offset string `json:"offset,omitempty"` // of the address, into the symbol
	RVA    string `json:"rva,omitempty"`
	VA     string `json:"va,omitempty"` // with the module's base
	Size   uint32 `json:"size,omitempty"`
	Kind   string `json:"kind,omitempty"` // function, data
	Line   string `json:"line,omitempty"`
	Error  string `json:"error,omitempty"`
}

// SymLookupResult is what SymLookup found.
type SymLookupResult struct {
	Module  string     `json:"module"`
	PDB     string     `json:"pdb"`
	Base    string     `json:"base,omitempty"`
	Symbols int        `json:"symbols"` // in the PDB
	Matches []SymMatch `json:"matches"`
	Notes   []string   `json:"notes,omitempty"`
}

// SymLookup looks symbols up.
func (m *Manager) SymLookup(ctx context.Context, o SymLookupOptions) (*SymLookupResult, error) {
	if len(o.Queries) == 0 || len(o.Queries) > 256 {
		return nil, errors.New("queries: give 1 to 256 names or addresses")
	}
	if m.cfg.SymCache == nil {
		return nil, errors.New("this server has no symbol cache")
	}
	n := 0
	for _, s := range []string{o.Module, o.ArtifactID, o.Image, o.PDB} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("give one of module (with vm_id), artifact_id, build_id and pdb")
	}
	res := &SymLookupResult{Matches: []SymMatch{}}
	key, err := m.modulePDB(ctx, &o, res)
	if err != nil {
		return nil, err
	}
	res.PDB = key
	f, done, err := m.openPDB(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("no symbols for %s: %w", res.Module, err)
	}
	defer done()
	res.Symbols = len(f.Symbols())
	if o.Base != 0 {
		res.Base = fmt.Sprintf("0x%x", o.Base)
	}
	lookupSymbols(f, o, res)
	return res, nil
}

// modulePDB finds the PDB of the module that o names (its key in the symbol
// cache), and o.Base if the module is loaded in the VM's kernel.
func (m *Manager) modulePDB(ctx context.Context, o *SymLookupOptions, res *SymLookupResult) (string, error) {
	key := ""
	switch {
	case o.PDB != "":
		name, id, ok := strings.Cut(strings.Trim(o.PDB, "/"), "/")
		id, _, _ = strings.Cut(id, "/")
		if !ok {
			return "", errors.New("pdb: <name>.pdb/<GUID><age>, as on the symbol server")
		}
		key, res.Module = name+"/"+id+"/"+name, name
	case o.Module != "":
		vm, err := m.Get(o.VM)
		if err != nil {
			return "", err
		}
		if vm.OS != "windows" {
			return "", errors.New("sym_lookup reads PDBs, of Windows modules; on Linux, dbg_eval and mem_read take kernel symbols")
		}
		if key, err = m.guestModule(ctx, vm, o, res); err != nil {
			return "", err
		}
	default:
		file := o.Image
		if o.ArtifactID != "" {
			a, err := m.Artifact(o.ArtifactID)
			if err != nil {
				return "", err
			}
			file = a.Path
		}
		k, err := symcache.Keys(file)
		if err != nil {
			return "", fmt.Errorf("not a PE image: %w", err)
		}
		key, _, _ = strings.Cut(k.Image, "/")
		res.Module, key = key, k.PDB
	}
	if key == "" {
		return "", fmt.Errorf("%s names no PDB (no CodeView record)", res.Module)
	}
	return key, nil
}

// openPDB opens a PDB of the symbol cache, which fetches it if need be.
func (m *Manager) openPDB(ctx context.Context, key string) (*pdb.File, func(), error) {
	st, size, body := m.cfg.SymCache.Get(ctx, key)
	if st != 200 {
		return nil, nil, fmt.Errorf("%s is not on the symbol server or cannot be fetched (status %d)", key, st)
	}
	r, ok := body.(io.ReaderAt)
	if !ok {
		body.Close()
		return nil, nil, errors.New("the symbol cache's file cannot be read at random")
	}
	f, err := pdb.Open(r, size)
	if err != nil {
		body.Close()
		return nil, nil, err
	}
	return f, func() { body.Close() }, nil
}

func lookupSymbols(f *pdb.File, o SymLookupOptions, res *SymLookupResult) {
	if o.Limit <= 0 {
		o.Limit = 50
	}
	match := func(q string, s pdb.Symbol, rva uint32) SymMatch {
		x := SymMatch{Query: q, Name: s.Name, RVA: fmt.Sprintf("0x%x", rva), Size: s.Size, Kind: "data"}
		if s.Func {
			x.Kind = "function"
		}
		if rva != s.RVA {
			x.Offset = fmt.Sprintf("0x%x", rva-s.RVA)
		}
		if o.Base != 0 {
			x.VA = fmt.Sprintf("0x%x", o.Base+uint64(rva))
		}
		if s.Func {
			if file, line := f.Line(rva); line > 0 {
				x.Line = fmt.Sprintf("%s:%d", file, line)
			}
		}
		return x
	}
	for _, q := range o.Queries {
		q = strings.TrimSpace(q)
		if hexAddrRe.MatchString(q) && strings.HasPrefix(q, "0x") {
			v, err := strconv.ParseUint(q[2:], 16, 64)
			if err == nil && o.Base != 0 && v >= o.Base {
				v -= o.Base
			}
			if err != nil || v > 1<<32-1 {
				res.Matches = append(res.Matches, SymMatch{Query: q, Error: "not in the module (addresses need its base, or are relative to it)"})
				continue
			}
			s, ok := f.At(uint32(v))
			if !ok {
				res.Matches = append(res.Matches, SymMatch{Query: q, Error: "no symbol there"})
				continue
			}
			res.Matches = append(res.Matches, match(q, s, uint32(v)))
			continue
		}
		name := q
		if _, after, ok := strings.Cut(q, "!"); ok { // nt!NtCreateFile
			name = after
		}
		found, total := f.Find(name, o.Limit)
		if total == 0 {
			res.Matches = append(res.Matches, SymMatch{Query: q, Error: "no such symbol"})
		}
		for _, s := range found {
			res.Matches = append(res.Matches, match(q, s, s.RVA))
		}
		if total > len(found) {
			res.Notes = append(res.Notes, fmt.Sprintf("%s: %d of %d matches shown (limit)", q, len(found), total))
		}
	}
}

// guestModule finds a module of a Windows VM: its PDB's key and, if it is
// loaded in the kernel, its base (o.Base).
func (m *Manager) guestModule(ctx context.Context, vm *VM, o *SymLookupOptions, res *SymLookupResult) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	g := vm.QGA()
	want := o.Module
	if want == "nt" {
		want = "ntoskrnl.exe"
	}
	base := strings.ToLower(want[strings.LastIndexAny(want, `/\`)+1:])
	var paths []string
	if base != strings.ToLower(want) {
		paths = []string{want}
	}
	helper, err := pushWinHelper(ctx, g)
	if err == nil {
		r, xerr := g.Exec(ctx, helper, []string{"modules"}, nil, 1<<20)
		if err = guestOK(r, xerr); err == nil {
			va, file := findModule(r.Stdout, base)
			if va != 0 && o.Base == 0 {
				o.Base = va
			}
			if file != "" && paths == nil {
				paths = append(paths, file)
			}
		}
	}
	if err != nil {
		res.Notes = append(res.Notes, "the loaded modules cannot be listed: "+err.Error())
	}
	if paths == nil {
		paths = []string{`C:\Windows\System32\` + want, `C:\Windows\System32\drivers\` + want}
	}
	for _, p := range paths {
		var k symcache.PEKeys
		if k, err = symcache.KeysFrom(&guestFile{ctx: ctx, vm: vm, path: p}, base); err == nil {
			res.Module = p
			return k.PDB, nil
		}
	}
	return "", fmt.Errorf("%s: %w", paths[0], err)
}

// findModule finds a module by file name in the helper's list.
func findModule(list, name string) (base uint64, file string) {
	for _, l := range strings.Split(list, "\n") {
		addr, p, ok := strings.Cut(strings.TrimRight(l, "\r"), "\t")
		if !ok || !strings.EqualFold(path.Base(strings.ReplaceAll(p, `\`, "/")), name) {
			continue
		}
		base, _ = strconv.ParseUint(addr, 16, 64) // 0: the guest hides it
		const root = `\systemroot\`
		p = strings.TrimPrefix(p, `\??\`)
		if len(p) > len(root) && strings.EqualFold(p[:len(root)], root) {
			p = `C:\Windows\` + p[len(root):]
		} else if strings.HasPrefix(p, `\`) {
			p = "C:" + p // \Windows\...
		}
		return base, p
	}
	return 0, ""
}

// guestFile reads parts of a guest file, 64 KiB at a time.
type guestFile struct {
	ctx   context.Context
	vm    *VM
	path  string
	block map[int64][]byte
}

func (f *guestFile) ReadAt(p []byte, off int64) (int, error) {
	const size = 64 << 10
	n := 0
	for n < len(p) {
		at := (off + int64(n)) / size
		b, ok := f.block[at]
		if !ok {
			var err error
			if b, _, err = f.vm.QGA().ReadFile(f.ctx, f.path, at*size, size); err != nil {
				return n, err
			}
			if f.block == nil {
				f.block = map[int64][]byte{}
			}
			f.block[at] = b
		}
		in := int(off + int64(n) - at*size)
		if in >= len(b) {
			return n, io.EOF
		}
		n += copy(p[n:], b[in:])
	}
	return n, nil
}
