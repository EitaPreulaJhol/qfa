package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/etw"
	"qfa/internal/procstack"
)

// "qfa-winhelper trace WHAT" is win_trace's part in the guest. run records a
// trace around a command (an etw.RunSpec on stdin); report sums one up (an
// etw.ReportSpec); stop [DIR] ends a trace whose helper is gone, and removes
// what it left in DIR; providers [REGEXP] lists the event providers.

const sessionName = "qfa-trace"

var procNtQueryObject = ntdll.NewProc("NtQueryObject")

func traceMain(args []string) int {
	err := errors.New("usage: qfa-winhelper trace run | report | stop [DIR] | providers [REGEXP]")
	var res any
	if len(args) > 0 {
		switch args[0] {
		case "run":
			var spec etw.RunSpec
			if err = json.NewDecoder(os.Stdin).Decode(&spec); err == nil {
				res, err = traceRun(&spec)
			}
		case "report":
			var spec etw.ReportSpec
			if err = json.NewDecoder(os.Stdin).Decode(&spec); err == nil {
				res, err = traceReport(&spec)
			}
		case "stop":
			_, _ = stopTrace(sessionName)
			for _, dir := range args[1:] {
				l, _ := filepath.Glob(filepath.Join(dir, "trace-*.out"))
				for _, f := range l {
					_ = os.Remove(f)
				}
			}
			return 0
		case "providers":
			res, err = traceProviders(strings.Join(args[1:], " "))
		}
	}
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(res)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func traceProviders(pattern string) ([]string, error) {
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return nil, err
	}
	all, err := providers()
	if err != nil {
		return nil, err
	}
	out := []string{}
	for n, g := range all {
		if s := n + " " + g.String(); re.MatchString(s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out, nil
}

func enablePrivilege(name string) {
	var t windows.Token
	if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &t) != nil {
		return
	}
	defer t.Close()
	n, _ := windows.UTF16PtrFromString(name)
	p := windows.Tokenprivileges{PrivilegeCount: 1}
	if windows.LookupPrivilegeValue(nil, n, &p.Privileges[0].Luid) == nil {
		p.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
		_ = windows.AdjustTokenPrivileges(t, false, &p, 0, nil, nil)
	}
}

func traceRun(spec *etw.RunSpec) (*etw.Run, error) {
	res := &etw.Run{Kernel: spec.Kernel}
	var groups []etw.Group
	for _, n := range spec.Kernel {
		g, err := etw.FindGroup(n)
		if err != nil {
			return nil, err
		}
		groups = append(groups, g)
	}
	var known map[string]etw.GUID
	all := func() (m map[string]etw.GUID, err error) {
		if known == nil {
			known, err = providers()
		}
		return known, err
	}
	guids := make([]etw.GUID, len(spec.Providers))
	names := map[string]string{}
	for i, p := range spec.Providers {
		g, err := findProvider(p.Name, all)
		if err != nil {
			return nil, err
		}
		guids[i] = g
		names[g.String()] = strings.TrimPrefix(p.Name, "*")
	}
	enablePrivilege("SeSystemProfilePrivilege")
	_ = os.Remove(spec.File)
	h, err := startTrace(sessionName, spec.File, spec.MaxMB, groups, spec.Stacks)
	if err != nil {
		return nil, err
	}
	stopped := false
	defer func() {
		if !stopped {
			_, _ = stopTrace(sessionName)
		}
	}()
	for i, p := range spec.Providers {
		if err := enableProvider(h, guids[i], p, spec.Stacks); err != nil {
			return nil, fmt.Errorf("provider %s: %w", p.Name, err)
		}
	}
	if spec.Shell == "" {
		time.Sleep(time.Duration(spec.Seconds) * time.Second)
	} else if err := traced(spec, res); err != nil {
		return nil, err
	}
	time.Sleep(200 * time.Millisecond) // what is still on its way
	if err := quietTrace(h); err != nil {
		res.Notes = append(res.Notes, "the end of the trace may be long: "+err.Error())
	}
	p, err := stopTrace(sessionName)
	stopped = true
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil, fmt.Errorf("the end of the trace: %w", err)
	}
	res.Lost = p.lost + p.logBuffersLost
	st, err := os.Stat(spec.File)
	if err != nil {
		return nil, err
	}
	res.Bytes = st.Size()
	res.Full = res.Bytes >= int64(spec.MaxMB)<<20-int64(p.bufferKB)<<10
	if slices.Contains(spec.Kernel, "syscall") {
		res.Modules = kernelImages("ntoskrnl.exe", "win32k.sys", "win32kbase.sys", "win32kfull.sys")
	}
	b, err := json.Marshal(savedRun{res, names})
	if err == nil {
		err = os.WriteFile(spec.File+".json", b, 0o600)
	}
	return res, err
}

type savedRun struct {
	Run   *etw.Run          `json:"run"`
	Names map[string]string `json:"names"` // of the providers
}

// traced runs the command and waits for it, not for what it leaves behind.
func traced(spec *etw.RunSpec, res *etw.Run) error {
	var files [2]*os.File
	for i := range files {
		f, err := os.CreateTemp(filepath.Dir(spec.File), "trace-*.out")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		defer f.Close()
		files[i] = f
	}
	cmd := exec.Command(`C:\Windows\System32\cmd.exe`)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /s /c "` + spec.Shell + `"`, HideWindow: true}
	cmd.Stdout, cmd.Stderr = files[0], files[1]
	if err := cmd.Start(); err != nil {
		return err
	}
	res.PID = uint32(cmd.Process.Pid)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		c := cmd.ProcessState.ExitCode()
		res.ExitCode = &c
	case <-time.After(time.Duration(spec.TimeoutS) * time.Second):
		res.TimedOut = true
		_ = exec.Command(`C:\Windows\System32\taskkill.exe`, "/t", "/f", "/pid", strconv.Itoa(cmd.Process.Pid)).Run()
	}
	for i, to := range []*string{&res.Stdout, &res.Stderr} {
		b := make([]byte, 8192)
		n, _ := files[i].ReadAt(b, 0)
		*to = strings.ToValidUTF8(string(b[:max(n, 0)]), "?")
	}
	return nil
}

// kernelImages finds loaded drivers by name.
func kernelImages(names ...string) (out []procstack.Module) {
	_ = enableDebug()
	path := ntPaths()
	for _, d := range drivers() {
		if slices.Contains(names, strings.ToLower(filepath.Base(d.path))) {
			out = append(out, procstack.Module{Base: uint64(d.base), Path: path(d.path)})
		}
	}
	nameable(out, func(*procstack.Module) bool { return true })
	return out
}

func traceReport(spec *etw.ReportSpec) (*etw.Report, error) {
	b, err := os.ReadFile(spec.File + ".json")
	if err != nil {
		return nil, fmt.Errorf("no earlier trace: %w", err)
	}
	var saved savedRun
	if err := json.Unmarshal(b, &saved); err != nil {
		return nil, err
	}
	d := &describer{infos: map[string][]byte{}, maps: map[string][]byte{}, names: map[etw.GUID]string{}}
	for g, n := range saved.Names {
		if id, ok := etw.ParseGUID(g); ok {
			d.names[id] = n
		}
	}
	var e *etw.Engine
	err = readTrace(spec.File, func(freq int64) error {
		var err error
		e, err = etw.NewEngine(*spec, *saved.Run, freq, ntPaths())
		if err == nil {
			e.ObjectTypes(objectTypes())
		}
		return err
	}, func(r *eventRecord) {
		ev := etw.Event{Provider: r.provider, Opcode: r.opcode, CPU: int(r.cpu), PID: r.pid, TID: r.tid, Time: r.time}
		if r.dataLen > 0 {
			ev.Data = unsafe.Slice(r.data, r.dataLen)
		}
		if _, ours := d.names[r.provider]; ours {
			ev.Describe = func(text bool) (string, string) { return d.describe(r, text) }
		}
		for _, x := range r.extra() {
			if x.typ == 6 && x.size > 8 { // a stack, after an ID
				ev.Stack = unsafe.Slice((*uint64)(unsafe.Pointer(x.data)), x.size/8)[1:]
			}
		}
		e.Event(&ev)
	})
	if err != nil {
		return nil, err
	}
	res := e.Finish()
	used := map[uint64]bool{}
	mark := func(f *procstack.Frame) {
		if f != nil {
			if i, ok := slices.BinarySearchFunc(res.Modules, f.PC, func(m procstack.Module, pc uint64) int {
				if pc < m.Base {
					return 1
				} else if pc >= m.Base+m.Size {
					return -1
				}
				return 0
			}); ok {
				used[res.Modules[i].Base] = true
			}
		}
	}
	for i := range res.Rows {
		mark(res.Rows[i].Frame)
	}
	for i := range res.Lines {
		mark(res.Lines[i].Frame)
	}
	for i := range res.Stacks {
		for j := range res.Stacks[i].Frames {
			mark(&res.Stacks[i].Frames[j])
		}
	}
	res.Modules = slices.DeleteFunc(res.Modules, func(m procstack.Module) bool { return !used[m.Base] })
	nameable(res.Modules, func(*procstack.Module) bool { return true })
	return res, nil
}

// objectTypes are the names of the kernel's object types, by number.
func objectTypes() map[uint16]string {
	b := make([]uint64, 1<<13)
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), len(b)*8)
	const allTypes = 3
	var n uint32
	if r, _, _ := procNtQueryObject.Call(0, allTypes, uintptr(unsafe.Pointer(&b[0])), uintptr(len(raw)), uintptr(unsafe.Pointer(&n))); r != 0 {
		return nil
	}
	out := map[uint16]string{}
	at := 8
	for range binary.LittleEndian.Uint32(raw) {
		if at+104 > len(raw) { // OBJECT_TYPE_INFORMATION, then its name
			break
		}
		size, room := int(binary.LittleEndian.Uint16(raw[at:])), int(binary.LittleEndian.Uint16(raw[at+2:]))
		if at+104+room > len(raw) {
			break
		}
		out[uint16(raw[at+90])] = windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&raw[at+104])), size/2))
		at += (104 + room + 7) &^ 7
	}
	return out
}

// ntPaths turns \Device\HarddiskVolume3\Windows and \SystemRoot into C:\Windows.
func ntPaths() func(string) string {
	type drive struct{ nt, dos string }
	var l []drive
	for c := 'A'; c <= 'Z'; c++ {
		n, _ := windows.UTF16PtrFromString(string(c) + ":")
		var b [512]uint16
		if k, err := windows.QueryDosDevice(n, &b[0], uint32(len(b))); err == nil && k > 0 {
			if s := windows.UTF16ToString(b[:]); s != "" {
				l = append(l, drive{strings.ToLower(s), string(c) + ":"})
			}
		}
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return func(p string) string {
		if len(p) < 9 {
			return p
		}
		low := strings.ToLower(p)
		if strings.HasPrefix(low, `\systemroot\`) {
			return root + p[11:]
		}
		if strings.HasPrefix(low, `\windows\`) {
			return root + p[8:]
		}
		p = strings.TrimPrefix(p, `\??\`)
		for _, d := range l {
			if strings.HasPrefix(low, d.nt+`\`) {
				return d.dos + p[len(d.nt):]
			}
		}
		return p
	}
}
