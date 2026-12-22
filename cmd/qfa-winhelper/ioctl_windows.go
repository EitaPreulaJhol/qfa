package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/devio"
)

var (
	ntdll                     = windows.NewLazySystemDLL("ntdll.dll")
	procNtDeviceIoControlFile = ntdll.NewProc("NtDeviceIoControlFile")
	procNtReadFile            = ntdll.NewProc("NtReadFile")
	procNtWriteFile           = ntdll.NewProc("NtWriteFile")
)

// ioctlMain is "qfa-winhelper ioctl": it reads a devio.Spec from stdin, has
// a process of its own make the calls (ioctlRun) and prints a devio.Result.
func ioctlMain() int {
	err := func() error {
		var spec devio.Spec
		if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
			return err
		}
		if err := spec.Check(true); err != nil {
			return err
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		// The process cancels a request that takes too long by itself.
		res, err := devio.Supervise(exec.Command(self, "ioctl-run"), &spec, 5*time.Second, nil)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(res)
	}()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// ioctlRun makes the calls, saying how each went as soon as it is over.
func ioctlRun() int {
	say := func(m devio.Msg) { devio.Say(os.Stdout, m) }
	fail := func(err error) int {
		say(devio.Msg{Error: err.Error(), Done: true})
		return 0
	}
	var spec devio.Spec
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		return fail(err)
	}
	page, err := windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return fail(err)
	}
	mark := devio.NewMark(unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(nil), page)), 4096), spec.Mark)
	_ = windows.VirtualLock(page, 4096)

	path, err := devicePath(spec.Device)
	if err != nil {
		return fail(err)
	}
	h, access, err := openDevice(path, spec.Access)
	if err != nil {
		return fail(fmt.Errorf("open %s: %w", path, err))
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return fail(err)
	}
	say(devio.Msg{Path: path, Access: access})
	for i := range spec.Calls {
		mark.Set(i)
		r, over := deviceCall(h, ev, &spec.Calls[i], time.Duration(spec.TimeoutMS)*time.Millisecond, spec.MaxOut)
		if !over {
			// The driver still has the buffers. Say nothing: this is a hang.
			time.Sleep(time.Hour)
		}
		say(devio.Msg{Call: r})
	}
	mark.Set(-1)
	_ = windows.CloseHandle(h)
	say(devio.Msg{Done: true})
	return 0
}

// devicePath is what CreateFile takes: a device can also be named as in the
// kernel, by its interface's GUID, or by its plain name.
func devicePath(d string) (string, error) {
	low := strings.ToLower(d)
	switch {
	case strings.HasPrefix(d, "{"):
		g, err := windows.GUIDFromString(d)
		if err != nil {
			return "", fmt.Errorf("device interface %s: %w", d, err)
		}
		l, err := windows.CM_Get_Device_Interface_List("", &g, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
		switch {
		case errors.Is(err, windows.ERROR_NO_SUCH_DEVICE_INTERFACE) || err == nil && len(l) == 0:
			return "", fmt.Errorf("no device has interface %s now", d)
		case err != nil:
			return "", fmt.Errorf("device interface %s: %w", d, err)
		case len(l) > 1:
			return "", fmt.Errorf("%d devices have that interface, give the path of one: %s", len(l), strings.Join(l[:min(len(l), 20)], " "))
		}
		return l[0], nil
	case strings.HasPrefix(low, `\device\`):
		return `\\.\GLOBALROOT` + d, nil
	case strings.HasPrefix(low, `\??\`):
		return `\\.\` + d[4:], nil
	case strings.HasPrefix(low, `\dosdevices\`):
		return `\\.\` + d[12:], nil
	case strings.HasPrefix(d, `\\`), len(d) > 2 && d[1] == ':':
		return d, nil
	}
	return `\\.\` + d, nil
}

var openModes = []struct {
	name   string
	access uint32
}{{"rw", windows.GENERIC_READ | windows.GENERIC_WRITE}, {"r", windows.GENERIC_READ}, {"w", windows.GENERIC_WRITE}, {"none", 0}}

// openDevice opens it as asked or, with no access given, as it lets itself
// be opened.
func openDevice(path, access string) (windows.Handle, string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, "", err
	}
	var first error
	for _, m := range openModes {
		if access != "" && access != m.name {
			continue
		}
		h, err := windows.CreateFile(p, m.access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			return h, m.name, nil
		}
		if first == nil {
			first = err
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			break
		}
	}
	return 0, "", first
}

// deviceCall makes a call; over: the driver is done with it.
func deviceCall(h, ev windows.Handle, c *devio.Call, timeout time.Duration, maxOut int) (r *devio.CallResult, over bool) {
	in := devio.NewBuffer(len(c.In), c.In, c.Pointers)
	out := devio.NewBuffer(c.Out, nil, nil)
	addr := func(b *devio.Buffer) uintptr {
		if b.Len() == 0 {
			return 0
		}
		return b.Addr()
	}
	iosb := new(windows.IO_STATUS_BLOCK)
	var offset int64
	_ = windows.ResetEvent(ev)
	start := time.Now()
	var st uintptr
	switch c.Op {
	case devio.Ioctl:
		st, _, _ = procNtDeviceIoControlFile.Call(uintptr(h), uintptr(ev), 0, 0, uintptr(unsafe.Pointer(iosb)), uintptr(c.Code),
			addr(in), uintptr(in.Len()), addr(out), uintptr(out.Len()))
	case devio.Read:
		st, _, _ = procNtReadFile.Call(uintptr(h), uintptr(ev), 0, 0, uintptr(unsafe.Pointer(iosb)), addr(out), uintptr(out.Len()), uintptr(unsafe.Pointer(&offset)), 0)
	default:
		st, _, _ = procNtWriteFile.Call(uintptr(h), uintptr(ev), 0, 0, uintptr(unsafe.Pointer(iosb)), addr(in), uintptr(in.Len()), uintptr(unsafe.Pointer(&offset)), 0)
	}
	status := windows.NTStatus(uint32(st))
	timedOut := false
	if status == windows.STATUS_PENDING {
		if w, _ := windows.WaitForSingleObject(ev, uint32(timeout.Milliseconds())); w != windows.WAIT_OBJECT_0 {
			timedOut = true
			_ = windows.CancelIoEx(h, nil)
			if w, _ := windows.WaitForSingleObject(ev, 2000); w != windows.WAIT_OBJECT_0 {
				return nil, false
			}
		}
		status = iosb.Status
	}
	r = &devio.CallResult{OK: uint32(status) < 0x80000000, Status: statusName(status), US: time.Since(start).Microseconds()}
	// On an error the kernel may leave the status block as it was.
	n := int(min(iosb.Information, uintptr(c.Out)))
	r.Ret = int64(iosb.Information)
	if status != windows.STATUS_SUCCESS {
		r.Message = status.Error()
	}
	if timedOut {
		r.Message = strings.TrimSpace("qfa cancelled it, it was pending for too long. " + r.Message)
	}
	r.OutLen = max(n, out.Changed())
	r.Out, r.Past = devio.Cut(out.Bytes()[:r.OutLen], maxOut), out.Past()
	r.Pointers = in.Pointed(maxOut)
	in.Keep()
	out.Keep()
	runtime.KeepAlive(iosb)
	runtime.KeepAlive(&offset)
	return r, true
}

// statusNames are those a driver's author would look for.
var statusNames = map[windows.NTStatus]string{
	windows.STATUS_SUCCESS:                "STATUS_SUCCESS",
	windows.STATUS_TIMEOUT:                "STATUS_TIMEOUT",
	windows.STATUS_MORE_ENTRIES:           "STATUS_MORE_ENTRIES",
	windows.STATUS_DATATYPE_MISALIGNMENT:  "STATUS_DATATYPE_MISALIGNMENT",
	windows.STATUS_BUFFER_OVERFLOW:        "STATUS_BUFFER_OVERFLOW",
	windows.STATUS_DEVICE_BUSY:            "STATUS_DEVICE_BUSY",
	windows.STATUS_NO_MORE_ENTRIES:        "STATUS_NO_MORE_ENTRIES",
	windows.STATUS_UNSUCCESSFUL:           "STATUS_UNSUCCESSFUL",
	windows.STATUS_NOT_IMPLEMENTED:        "STATUS_NOT_IMPLEMENTED",
	windows.STATUS_INFO_LENGTH_MISMATCH:   "STATUS_INFO_LENGTH_MISMATCH",
	windows.STATUS_ACCESS_VIOLATION:       "STATUS_ACCESS_VIOLATION",
	windows.STATUS_INVALID_HANDLE:         "STATUS_INVALID_HANDLE",
	windows.STATUS_INVALID_PARAMETER:      "STATUS_INVALID_PARAMETER",
	windows.STATUS_NO_SUCH_DEVICE:         "STATUS_NO_SUCH_DEVICE",
	windows.STATUS_INVALID_DEVICE_REQUEST: "STATUS_INVALID_DEVICE_REQUEST",
	windows.STATUS_END_OF_FILE:            "STATUS_END_OF_FILE",
	windows.STATUS_ACCESS_DENIED:          "STATUS_ACCESS_DENIED",
	windows.STATUS_BUFFER_TOO_SMALL:       "STATUS_BUFFER_TOO_SMALL",
	windows.STATUS_OBJECT_TYPE_MISMATCH:   "STATUS_OBJECT_TYPE_MISMATCH",
	windows.STATUS_OBJECT_NAME_NOT_FOUND:  "STATUS_OBJECT_NAME_NOT_FOUND",
	windows.STATUS_SHARING_VIOLATION:      "STATUS_SHARING_VIOLATION",
	windows.STATUS_DELETE_PENDING:         "STATUS_DELETE_PENDING",
	windows.STATUS_PRIVILEGE_NOT_HELD:     "STATUS_PRIVILEGE_NOT_HELD",
	windows.STATUS_INTEGER_OVERFLOW:       "STATUS_INTEGER_OVERFLOW",
	windows.STATUS_INSUFFICIENT_RESOURCES: "STATUS_INSUFFICIENT_RESOURCES",
	windows.STATUS_DEVICE_NOT_CONNECTED:   "STATUS_DEVICE_NOT_CONNECTED",
	windows.STATUS_DEVICE_NOT_READY:       "STATUS_DEVICE_NOT_READY",
	windows.STATUS_IO_TIMEOUT:             "STATUS_IO_TIMEOUT",
	windows.STATUS_NOT_SUPPORTED:          "STATUS_NOT_SUPPORTED",
	windows.STATUS_INVALID_USER_BUFFER:    "STATUS_INVALID_USER_BUFFER",
	windows.STATUS_CANCELLED:              "STATUS_CANCELLED",
	windows.STATUS_INVALID_ADDRESS:        "STATUS_INVALID_ADDRESS",
	windows.STATUS_INVALID_DEVICE_STATE:   "STATUS_INVALID_DEVICE_STATE",
	windows.STATUS_IO_DEVICE_ERROR:        "STATUS_IO_DEVICE_ERROR",
	windows.STATUS_INVALID_BUFFER_SIZE:    "STATUS_INVALID_BUFFER_SIZE",
	windows.STATUS_NOT_FOUND:              "STATUS_NOT_FOUND",
}

func statusName(s windows.NTStatus) string {
	if n := statusNames[s]; n != "" {
		return fmt.Sprintf("0x%08x %s", uint32(s), n)
	}
	return fmt.Sprintf("0x%08x", uint32(s))
}
