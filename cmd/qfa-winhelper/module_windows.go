package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/modcmp"
	"qfa/internal/procstack"
)

const maxModule = 1 << 30

// moduleMain is "qfa-winhelper module PID OUT WHAT [NAME]" (module_dump): it
// compares the images in a process with their files. WHAT is one of them, by
// name, path or an address in it, whose memory goes to OUT; or "-": all of
// them, without a dump. The answer has the module list too, to name
// addresses with.
func moduleMain(args []string) int {
	err := errors.New("usage: qfa-winhelper module PID OUT WHAT [NAME]")
	if len(args) >= 3 {
		pid, _ := strconv.ParseUint(args[0], 10, 32)
		var r *modcmp.Process
		var mods []procstack.Module
		if r, mods, err = checkProcess(uint32(pid), strings.Join(args[3:], " "), args[1], args[2]); err == nil {
			err = json.NewEncoder(os.Stdout).Encode(struct {
				*modcmp.Process
				Images []procstack.Module `json:"images"`
			}{r, mods})
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func checkProcess(pid uint32, name, out, what string) (*modcmp.Process, []procstack.Module, error) {
	debugErr := enableDebug()
	p, err := findProcess(pid, name)
	if err != nil {
		return nil, nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, p.pid)
	if err != nil {
		return nil, nil, fmt.Errorf("open process %d: %w (a protected process? SeDebugPrivilege: %v)", p.pid, err, debugErr)
	}
	defer windows.CloseHandle(h)
	mods := processModules(p.pid)
	if len(mods) == 0 {
		return nil, nil, fmt.Errorf("the modules of process %d cannot be listed", p.pid)
	}
	res := &modcmp.Process{PID: int(p.pid), Name: p.name}
	in := func(at uint64) int {
		return slices.IndexFunc(mods, func(m procstack.Module) bool { return at >= m.Base && at < m.Base+m.Size })
	}
	picked := mods
	if what != "-" {
		n := -1
		if a, ok := strings.CutPrefix(what, "0x"); ok {
			at, err := strconv.ParseUint(a, 16, 64)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not an address", what)
			}
			if n = in(at); n < 0 {
				var mi windows.MemoryBasicInformation
				if err := windows.VirtualQueryEx(h, uintptr(at), &mi, unsafe.Sizeof(mi)); err != nil || mi.State != windows.MEM_COMMIT {
					return nil, nil, fmt.Errorf("nothing is mapped at %s", what)
				}
				b, _ := processMemory(h, uint64(mi.BaseAddress), int(min(uint64(mi.RegionSize), maxModule)))
				res.Dumped = fmt.Sprintf("%s-%d-%x.bin", p.name, p.pid, mi.BaseAddress)
				return res, nil, os.WriteFile(out, b, 0o600)
			}
		} else {
			var names []string
			for i, m := range mods {
				base := filepath.Base(m.Path)
				if strings.EqualFold(m.Path, what) || strings.EqualFold(base, what) {
					if n >= 0 {
						return nil, nil, fmt.Errorf("two modules are called %s: give the path or the address (0x%x, 0x%x)", what, mods[n].Base, m.Base)
					}
					n = i
				}
				names = append(names, base)
			}
			if n < 0 {
				return nil, nil, fmt.Errorf("the process has no module %q; it has: %s", what, strings.Join(names, ", "))
			}
		}
		picked = mods[n : n+1]
	} else {
		res.Regions = strayCode(h, in)
		if len(res.Regions) == modcmp.MaxRegions {
			res.Notes = append(res.Notes, fmt.Sprintf("the first %d regions of code without a module", modcmp.MaxRegions))
		}
	}
	for _, m := range picked {
		x := modcmp.Module{Name: filepath.Base(m.Path), Path: m.Path, Base: m.Base, Size: m.Size}
		image, there := processMemory(h, m.Base, int(min(m.Size, maxModule)))
		file, err := os.ReadFile(m.Path)
		if err == nil {
			x.Report, err = modcmp.ComparePE(image, file, m.Base, there)
		}
		if err != nil {
			x.Error = err.Error()
		} else {
			// 32-bit system libraries call the system through a pointer that
			// is set to wow64cpu.dll; elsewhere, it is a hook.
			x.Drop(func(p modcmp.Patch) bool {
				at := (p.Addr - m.Base) &^ 3
				if p.Code || p.Len > 4 || m.Base>>32 != 0 || at+4 > uint64(len(image)) {
					return false
				}
				n := in(uint64(binary.LittleEndian.Uint32(image[at:])))
				return n >= 0 && strings.EqualFold(filepath.Base(mods[n].Path), "wow64cpu.dll")
			})
		}
		if what != "-" {
			b, derr := modcmp.DumpPE(image, m.Base)
			if derr != nil {
				b = image
				res.Notes = append(res.Notes, "the dump is the memory as it is: "+derr.Error())
			}
			res.Dumped = x.Name
			if err := os.WriteFile(out, b, 0o600); err != nil {
				return nil, nil, err
			}
		}
		res.Modules = append(res.Modules, x)
	}
	nameable(mods, func(m *procstack.Module) bool {
		return slices.ContainsFunc(res.Modules, func(x modcmp.Module) bool {
			return x.Report != nil && slices.ContainsFunc(x.Patches, func(p modcmp.Patch) bool {
				return p.Addr >= m.Base && p.Addr < m.Base+m.Size || p.Target >= m.Base && p.Target < m.Base+m.Size
			})
		})
	})
	return res, mods, nil
}

// processMemory reads what it can of a range.
func processMemory(h windows.Handle, at uint64, n int) ([]byte, func(i int) bool) {
	const page = 4096
	b := make([]byte, n)
	if n == 0 || readMemory(h, at, b) {
		return b, nil
	}
	missing := map[int]bool{}
	for i := 0; i < n; i += page { // images start on a page
		if !readMemory(h, at+uint64(i), b[i:min(i+page, n)]) {
			missing[i/page] = true
		}
	}
	return b, func(i int) bool { return !missing[i/page] }
}

// strayCode lists executable memory outside of the modules.
func strayCode(h windows.Handle, module func(at uint64) int) (out []modcmp.Region) {
	var mi windows.MemoryBasicInformation
	for at := uint64(0); windows.VirtualQueryEx(h, uintptr(at), &mi, unsafe.Sizeof(mi)) == nil && len(out) < modcmp.MaxRegions; {
		start, end := uint64(mi.BaseAddress), uint64(mi.BaseAddress)+uint64(mi.RegionSize)
		if end <= at {
			break
		}
		at = end
		if mi.State != windows.MEM_COMMIT || mi.Protect&0xf0 == 0 || mi.Protect&(windows.PAGE_GUARD|windows.PAGE_NOACCESS) != 0 || module(start) >= 0 {
			continue
		}
		b, _ := processMemory(h, start, 16)
		out = append(out, modcmp.Region{Addr: start, Size: end - start, Prot: protection(mi.Protect),
			Kind:  map[uint32]string{0x20000: "private", 0x40000: "mapped", 0x1000000: "image, not in the module list"}[mi.Type],
			Image: string(b[:2]) == "MZ", Start: hex.EncodeToString(b)})
	}
	return out
}
