package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/memscan"
)

// memsearchMain is "qfa-winhelper memsearch PID SPEC [NAME]": it searches the
// memory of a process, which runs on meanwhile.
func memsearchMain(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: qfa-winhelper memsearch PID SPEC [NAME]")
		return 2
	}
	r, err := memsearch(args[0], strings.Join(args[2:], " "), args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	return 0
}

func memsearch(pidArg, name, spec string) (*memscan.Result, error) {
	var sp memscan.Spec
	if err := json.Unmarshal([]byte(spec), &sp); err != nil {
		return nil, err
	}
	s, err := memscan.New(sp)
	if err != nil {
		return nil, err
	}
	_ = enableDebug()
	pid, _ := strconv.ParseUint(pidArg, 10, 32)
	p, err := findProcess(uint32(pid), name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, p.pid)
	if err != nil {
		return nil, fmt.Errorf("open process %d: %w (protected processes cannot be read; search physical memory instead)", p.pid, err)
	}
	defer windows.CloseHandle(h)
	const page = 4096
	buf := make([]byte, 256*page)
	read := func(at uint64, b []byte) bool {
		var n uintptr
		return windows.ReadProcessMemory(h, uintptr(at), &b[0], uintptr(len(b)), &n) == nil && n == uintptr(len(b))
	}
	var mi windows.MemoryBasicInformation
	for at := uint64(0); windows.VirtualQueryEx(h, uintptr(at), &mi, unsafe.Sizeof(mi)) == nil; {
		start, end := uint64(mi.BaseAddress), uint64(mi.BaseAddress)+uint64(mi.RegionSize)
		if end <= at {
			break
		}
		at = end
		if mi.State != windows.MEM_COMMIT || mi.Protect&(windows.PAGE_GUARD|windows.PAGE_NOACCESS) != 0 {
			continue
		}
		s.Flush()
		s.Region = protection(mi.Protect) + " " + map[uint32]string{0x20000: "private", 0x40000: "mapped", 0x1000000: "image"}[mi.Type]
		for a := start; a < end; {
			b := buf[:min(uint64(len(buf)), end-a)]
			if read(a, b) {
				s.Feed(a, b)
			} else {
				for p := 0; p < len(b); p += page {
					if read(a+uint64(p), b[p:p+page]) {
						s.Feed(a+uint64(p), b[p:p+page])
					}
				}
			}
			a += uint64(len(b))
		}
	}
	s.Flush()
	s.PID, s.Name = int(p.pid), p.name
	return &s.Result, nil
}

func protection(p uint32) string {
	switch p & 0xff {
	case windows.PAGE_READONLY:
		return "r--"
	case windows.PAGE_READWRITE, windows.PAGE_WRITECOPY:
		return "rw-"
	case windows.PAGE_EXECUTE:
		return "--x"
	case windows.PAGE_EXECUTE_READ:
		return "r-x"
	}
	return "rwx"
}
