package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// vbsMain is "qfa-winhelper vbs [seconds]": Windows' Device Guard state as
// JSON, for guests where PowerShell takes minutes. What runs comes from the
// kernel; the lists from WMI, which gets that many seconds.

type vbsState struct {
	Status     int     `json:"status"`
	Available  []int32 `json:"available"`
	Required   []int32 `json:"required"`
	Services   []int32 `json:"services"`
	Hypervisor bool    `json:"hypervisor"`
	Launch     string  `json:"launch"`
	BootDebug  bool    `json:"bootdebug"`
	HVCI       bool    `json:"hvci"`
	Note       string  `json:"note,omitempty"`
}

const systemIsolatedUserModeInformation = 165

// cpuid1ecx is ECX of CPUID leaf 1.
func cpuid1ecx() uint32

var (
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
	launchRe                     = regexp.MustCompile(`(?m)^hypervisorlaunchtype\s+(\S+)`)
	bootDebugRe                  = regexp.MustCompile(`(?m)^bootdebug\s+Yes`)
)

func vbsMain(args []string) int {
	wait := 60 * time.Second
	if len(args) > 0 {
		if n, err := strconv.Atoi(args[0]); err == nil && n > 0 {
			wait = time.Duration(n) * time.Second
		}
	}
	st, err := vbsQuery(wait)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = json.NewEncoder(os.Stdout).Encode(st)
	return 0
}

func dword(key, name string) uint64 {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, key, registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer k.Close()
	v, _, _ := k.GetIntegerValue(name)
	return v
}

func vbsQuery(wait time.Duration) (*vbsState, error) {
	const guard = `SYSTEM\CurrentControlSet\Control\DeviceGuard`
	st := &vbsState{HVCI: dword(guard+`\Scenarios\HypervisorEnforcedCodeIntegrity`, "Enabled") == 1,
		Hypervisor: cpuid1ecx()>>31 != 0}
	var ium [16]byte
	r, _, _ := procNtQuerySystemInformation.Call(systemIsolatedUserModeInformation, uintptr(unsafe.Pointer(&ium)), 16, 0)
	switch {
	case r == 0 && ium[0]&1 != 0: // SecureKernelRunning
		st.Status = 2
		if ium[0]&2 != 0 { // HvciEnabled
			st.Services = []int32{2}
		}
	case dword(guard, "EnableVirtualizationBasedSecurity") == 1:
		st.Status = 1
	}
	b, err := exec.Command("bcdedit.exe", "/enum", "{current}").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("bcdedit: %w: %s", err, strings.TrimSpace(string(b)))
	}
	if m := launchRe.FindSubmatch(b); m != nil {
		st.Launch = string(m[1])
	}
	st.BootDebug = bootDebugRe.Match(b)

	type answer struct {
		lists map[string][]int32
		err   error
	}
	done := make(chan answer, 1)
	go func() {
		l, err := deviceGuard()
		done <- answer{l, err}
	}()
	select {
	case a := <-done:
		if err = a.err; err == nil {
			st.Available, st.Required, st.Services = a.lists["AvailableSecurityProperties"], a.lists["RequiredSecurityProperties"], a.lists["SecurityServicesRunning"]
			st.Status = int(a.lists["VirtualizationBasedSecurityStatus"][0])
			return st, nil
		}
	case <-time.After(wait):
		err = fmt.Errorf("no answer in %s", wait)
	}
	st.Note = "Device Guard's properties are missing (WMI: " + err.Error() + "); the rest is from the kernel and the registry"
	return st, nil
}

// The little of COM that one WMI object takes.

type comObject struct{ vtbl *[32]uintptr }

// call has its arguments on the heap, as LazyProc.Call does: the stack may
// move before the system sees them.
//
//go:uintptrescapes
func (o *comObject) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.vtbl[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	return hresult(r)
}

func hresult(r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("error 0x%x", uint32(r))
	}
	return nil
}

type variant struct {
	vt   uint16
	_    [3]uint16
	data [2]uint64
}

type safeArray struct {
	dims, features uint16
	size, locks    uint32
	data           unsafe.Pointer
	count          uint32
	lower          int32
}

var (
	ole32                = windows.NewLazySystemDLL("ole32.dll")
	oleaut32             = windows.NewLazySystemDLL("oleaut32.dll")
	procCoInitializeEx   = ole32.NewProc("CoInitializeEx")
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")
	procCoSetBlanket     = ole32.NewProc("CoSetProxyBlanket")
	procSysAllocString   = oleaut32.NewProc("SysAllocString")

	clsidWbemLocator = windows.GUID{Data1: 0x4590f811, Data2: 0x1d3a, Data3: 0x11d0, Data4: [8]byte{0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}}
	iidIWbemLocator  = windows.GUID{Data1: 0xdc12a687, Data2: 0x737f, Data3: 0x11cf, Data4: [8]byte{0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24}}
)

func bstr(s string) uintptr {
	p, _ := windows.UTF16PtrFromString(s)
	r, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(p)))
	return r
}

// deviceGuard reads Win32_DeviceGuard; a number is a list of one. The
// process ends right after, so nothing is released.
func deviceGuard() (map[string][]int32, error) {
	runtime.LockOSThread()
	if r, _, _ := procCoInitializeEx.Call(0, 0); hresult(r) != nil {
		return nil, hresult(r)
	}
	var loc, svc, list, obj *comObject
	r, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidWbemLocator)), 0, 1, uintptr(unsafe.Pointer(&iidIWbemLocator)), uintptr(unsafe.Pointer(&loc)))
	if err := hresult(r); err != nil {
		return nil, err
	}
	// IWbemLocator::ConnectServer
	if err := loc.call(3, bstr(`root\Microsoft\Windows\DeviceGuard`), 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&svc))); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	// Authentication level "call", impersonation level "impersonate".
	if r, _, _ := procCoSetBlanket.Call(uintptr(unsafe.Pointer(svc)), 10, 0, 0, 3, 3, 0, 0); hresult(r) != nil {
		return nil, hresult(r)
	}
	// IWbemServices::ExecQuery, forward only and returning at once
	if err := svc.call(20, bstr("WQL"), bstr("SELECT * FROM Win32_DeviceGuard"), 0x30, 0, uintptr(unsafe.Pointer(&list))); err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	if r, _, _ := procCoSetBlanket.Call(uintptr(unsafe.Pointer(list)), 10, 0, 0, 3, 3, 0, 0); hresult(r) != nil {
		return nil, hresult(r)
	}
	var n uint32
	// IEnumWbemClassObject::Next, waiting for as long as it takes
	if err := list.call(4, 0xffffffff, 1, uintptr(unsafe.Pointer(&obj)), uintptr(unsafe.Pointer(&n))); err != nil {
		return nil, err
	}
	if n == 0 || obj == nil {
		return nil, errors.New("no Win32_DeviceGuard")
	}
	out := map[string][]int32{}
	for _, name := range []string{"VirtualizationBasedSecurityStatus", "AvailableSecurityProperties", "RequiredSecurityProperties", "SecurityServicesRunning"} {
		var v variant
		p, _ := windows.UTF16PtrFromString(name)
		// IWbemClassObject::Get
		if err := obj.call(4, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&v)), 0, 0); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		switch v.vt {
		case 1: // VT_NULL
			out[name] = []int32{}
		case 3: // VT_I4
			out[name] = []int32{int32(v.data[0])}
		case 0x2003: // VT_ARRAY | VT_I4
			a := *(**safeArray)(unsafe.Pointer(&v.data))
			if a.dims != 1 || a.size != 4 {
				return nil, fmt.Errorf("%s: an unexpected array", name)
			}
			out[name] = append([]int32{}, unsafe.Slice((*int32)(a.data), a.count)...)
		default:
			return nil, fmt.Errorf("%s: unexpected type 0x%x", name, v.vt)
		}
	}
	if len(out["VirtualizationBasedSecurityStatus"]) != 1 {
		return nil, errors.New("no status")
	}
	return out, nil
}
