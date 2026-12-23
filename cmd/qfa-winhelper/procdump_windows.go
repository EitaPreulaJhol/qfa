package main

// "qfa-winhelper procdump" writes a minidump of a process (proc_dump) and
// "qfa-winhelper modules" lists the loaded kernel modules (sym_lookup):
//
//	qfa-winhelper procdump -pid N | -name NAME -out FILE [-mini]
//	qfa-winhelper modules

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dbghelp         = windows.NewLazySystemDLL("dbghelp.dll")
	procMiniDump    = dbghelp.NewProc("MiniDumpWriteDump")
	psapi           = windows.NewLazySystemDLL("psapi.dll")
	procEnumDrivers = psapi.NewProc("EnumDeviceDrivers")
	procDriverFileW = psapi.NewProc("GetDeviceDriverFileNameW")
)

const (
	dumpWithDataSegs       = 0x1
	dumpWithFullMemory     = 0x2
	dumpWithHandleData     = 0x4
	dumpWithUnloaded       = 0x20
	dumpWithIndirect       = 0x40
	dumpWithThreadData     = 0x100
	dumpWithFullMemoryInfo = 0x800
	dumpWithThreadInfo     = 0x1000
	dumpIgnoreInaccessible = 0x20000
)

// enableDebug turns SeDebugPrivilege on: SYSTEM has it, disabled, and needs
// it to open other users' processes and to see kernel addresses.
func enableDebug() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return err
	}
	defer tok.Close()
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	name, _ := windows.UTF16PtrFromString("SeDebugPrivilege")
	if err := windows.LookupPrivilegeValue(nil, name, &tp.Privileges[0].Luid); err != nil {
		return err
	}
	return windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

func procdumpMain(args []string) int {
	fs := flag.NewFlagSet("procdump", flag.ContinueOnError)
	pid := fs.Uint("pid", 0, "process id")
	name := fs.String("name", "", "image name, when only one process has it")
	out := fs.String("out", "", "dump file to write")
	mini := fs.Bool("mini", false, "stacks and referenced memory only")
	if err := fs.Parse(args); err != nil || (*pid == 0) == (*name == "") || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: qfa-winhelper procdump -pid N | -name NAME -out FILE [-mini]")
		return 2
	}
	res, err := procdump(uint32(*pid), *name, *out, *mini)
	if err != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(res)
	return 0
}

func procdump(pid uint32, name, out string, mini bool) (map[string]any, error) {
	debugErr := enableDebug()
	p, err := findProcess(pid, name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ|windows.PROCESS_DUP_HANDLE, false, p.pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			err = fmt.Errorf("%w (a protected process: a user-mode dump is not possible, use kd_dump; SeDebugPrivilege: %v)", err, debugErr)
		}
		return nil, fmt.Errorf("open process %d: %w", p.pid, err)
	}
	defer windows.CloseHandle(h)
	f, err := os.Create(out)
	if err != nil {
		return nil, err
	}
	typ := uintptr(dumpWithFullMemory | dumpWithFullMemoryInfo)
	if mini {
		typ = dumpWithDataSegs | dumpWithIndirect | dumpWithThreadData
	}
	typ |= dumpWithHandleData | dumpWithUnloaded | dumpWithThreadInfo | dumpIgnoreInaccessible
	r, _, err := procMiniDump.Call(uintptr(h), uintptr(p.pid), f.Fd(), typ, 0, 0, 0)
	if r == 0 {
		f.Close()
		return nil, fmt.Errorf("MiniDumpWriteDump: %w", err)
	}
	st, err := f.Stat()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"pid": p.pid, "name": p.name, "threads": p.threads, "bytes": st.Size()}, nil
}

type process struct {
	pid, threads uint32
	name         string
}

func processes() ([]process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var out []process
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out = append(out, process{pid: e.ProcessID, threads: e.Threads, name: windows.UTF16ToString(e.ExeFile[:])})
	}
	return out, nil
}

// psMain is "qfa-winhelper ps": a PID and a name per line (dbg_user).
func psMain() int {
	all, err := processes()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, p := range all {
		fmt.Println(p.pid, p.name)
	}
	return 0
}

func findProcess(pid uint32, name string) (*process, error) {
	all, err := processes()
	if err != nil {
		return nil, err
	}
	var found []process
	for _, p := range all {
		if name == "" && p.pid == pid || name != "" && p.pid != 0 && (strings.EqualFold(p.name, name) || strings.EqualFold(p.name, name+".exe")) {
			found = append(found, p)
		}
	}
	switch {
	case len(found) == 1:
		return &found[0], nil
	case len(found) == 0 && name == "":
		return nil, fmt.Errorf("no process %d", pid)
	case len(found) == 0:
		return nil, fmt.Errorf("no process named %q", name)
	}
	var pids []uint32
	for _, p := range found {
		pids = append(pids, p.pid)
	}
	return nil, fmt.Errorf("%d processes are named %q: give one of the PIDs %v", len(found), name, pids)
}

func modulesMain() int {
	if err := enableDebug(); err != nil {
		fmt.Fprintln(os.Stderr, "SeDebugPrivilege:", err)
	}
	l := drivers()
	if len(l) == 0 {
		fmt.Fprintln(os.Stderr, "EnumDeviceDrivers found nothing")
		return 1
	}
	for _, d := range l {
		fmt.Printf("%x\t%s\n", d.base, d.path)
	}
	return 0
}

type driver struct {
	base uintptr
	path string
}

// drivers are the kernel's modules, in the order they were loaded.
func drivers() (out []driver) {
	bases := make([]uintptr, 4096)
	var need uint32
	size := uint32(len(bases)) * uint32(unsafe.Sizeof(bases[0]))
	if r, _, _ := procEnumDrivers.Call(uintptr(unsafe.Pointer(&bases[0])), uintptr(size), uintptr(unsafe.Pointer(&need))); r == 0 {
		return nil
	}
	for _, b := range bases[:min(need, size)/uint32(unsafe.Sizeof(bases[0]))] {
		var name [windows.MAX_PATH]uint16
		if n, _, _ := procDriverFileW.Call(b, uintptr(unsafe.Pointer(&name[0])), uintptr(len(name))); n > 0 {
			out = append(out, driver{b, windows.UTF16ToString(name[:])})
		}
	}
	return out
}
