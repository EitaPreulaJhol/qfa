package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"qfa/internal/devio"
)

const logLines = 200

// ioctlMain is ioctl_send's helper: it reads a devio.Spec from stdin, has a
// process of its own make the calls (ioctlRun) and prints a devio.Result.
func ioctlMain() error {
	var spec devio.Spec
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		return err
	}
	if err := spec.Check(false); err != nil {
		return err
	}
	cmd := exec.Command("/proc/self/exe", "ioctl-run")
	cmd.Dir = "/"
	noCov := ""
	if spec.Coverage {
		if k, err := openKCOV(); err != nil {
			noCov, spec.Coverage = err.Error(), false
		} else {
			cmd.ExtraFiles = []*os.File{k}
		}
	}
	if spec.UID != 0 {
		id := uint32(spec.UID)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: id, Gid: id}}
	}
	klog, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err == nil {
		_, _ = syscall.Seek(klog, 0, 2)
	}
	res, serr := devio.Supervise(cmd, &spec, 0, func(pid, tid int) (string, bool) {
		dir := fmt.Sprintf("/proc/%d/task/%d/", pid, tid)
		stat, err := os.ReadFile(dir + "stat")
		_, state, _ := strings.Cut(string(stat[max(bytes.LastIndexByte(stat, ')'), 0):]), " ")
		b, _ := os.ReadFile(dir + "stack")
		return strings.TrimSpace(string(b)), err == nil && !strings.HasPrefix(state, "Z") && !strings.HasPrefix(state, "X")
	})
	if serr != nil {
		return serr
	}
	if noCov != "" {
		res.NoCov = noCov
	}
	if err == nil {
		res.Log = kernelLog(klog)
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

// kernelLog reads what came to /dev/kmsg since it was opened.
func kernelLog(fd int) []string {
	var out []string
	buf := make([]byte, 8192)
	for len(out) < logLines {
		n, err := syscall.Read(fd, buf)
		if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.EINTR) {
			continue // some were overwritten
		}
		if err != nil || n <= 0 {
			break
		}
		// "6,1234,5678,-;text", then lines of properties.
		_, text, ok := strings.Cut(string(buf[:n]), ";")
		if ok {
			text, _, _ = strings.Cut(text, "\n")
			out = append(out, text)
		}
	}
	return out
}

// ioctlRun makes the calls, saying how each went as soon as it is over.
func ioctlRun() error {
	var spec devio.Spec
	if err := json.NewDecoder(os.Stdin).Decode(&spec); err != nil {
		return err
	}
	runtime.LockOSThread() // KCOV is per thread
	say := func(m devio.Msg) { devio.Say(os.Stdout, m) }
	say(devio.Msg{TID: syscall.Gettid()})
	fail := func(err error) error {
		say(devio.Msg{Error: err.Error(), Done: true})
		return nil
	}
	var kcov *os.File
	var cover []uint64
	if spec.Coverage {
		kcov = os.NewFile(3, "kcov")
		syscall.CloseOnExec(3)
		var err error
		if cover, err = mapKCOV(kcov); err != nil {
			say(devio.Msg{NoCov: err.Error()})
		}
	}
	page, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANONYMOUS)
	if err != nil {
		return fail(err)
	}
	mark := devio.NewMark(page, spec.Mark)
	_ = syscall.Mlock(page)

	fd, access, err := openDevice(spec.Device, spec.Access)
	if err != nil {
		return fail(fmt.Errorf("open %s: %s", spec.Device, explain(err)))
	}
	say(devio.Msg{Path: spec.Device, Access: access})
	seen := map[uint64]bool{}
	for i := range spec.Calls {
		mark.Set(i)
		if cover != nil {
			cover[0] = 0
			if err := ioctl(kcov.Fd(), kcovEnable, tracePC); err != nil {
				say(devio.Msg{NoCov: "KCOV_ENABLE: " + err.Error()})
				cover = nil
			}
		}
		r, done := deviceCall(fd, &spec.Calls[i], cover != nil, kcov, spec.MaxOut)
		if cover != nil {
			own := map[uint64]bool{}
			for _, pc := range cover[1 : 1+min(cover[0], kcovWords-1)] {
				own[pc], seen[pc] = true, true
			}
			r.Points = len(own)
		}
		say(devio.Msg{Call: r})
		runtime.KeepAlive(done)
	}
	mark.Set(-1)
	pcs := make([]uint64, 0, len(seen))
	for pc := range seen {
		pcs = append(pcs, pc)
	}
	slices.Sort(pcs)
	_ = syscall.Close(fd)
	say(devio.Msg{PCs: pcs, Done: true})
	return nil
}

var openModes = []struct {
	name string
	flag int
}{{"rw", syscall.O_RDWR}, {"r", syscall.O_RDONLY}, {"w", syscall.O_WRONLY}}

// openDevice opens it as asked or, with no access given, as it lets itself
// be opened.
func openDevice(path, access string) (int, string, error) {
	var first error
	for _, m := range openModes {
		if access != "" && access != m.name {
			continue
		}
		fd, err := syscall.Open(path, m.flag|syscall.O_CLOEXEC, 0)
		if err == nil {
			return fd, m.name, nil
		}
		if first == nil {
			first = err
		}
		if !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EISDIR) {
			break
		}
	}
	return -1, "", first
}

func explain(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		return unix.ErrnoName(e) + " (" + e.Error() + ")"
	}
	return err.Error()
}

// deviceCall makes a call. The buffer must live on until it returns.
func deviceCall(fd int, c *devio.Call, covered bool, kcov *os.File, maxOut int) (*devio.CallResult, *devio.Buffer) {
	size := c.LinuxSize()
	buf := devio.NewBuffer(size, c.In, c.Pointers)
	nr, a, b := uintptr(syscall.SYS_IOCTL), uintptr(c.Code), uintptr(0)
	switch {
	case c.Op != devio.Ioctl:
		nr, a, b = syscall.SYS_READ, buf.Addr(), uintptr(size)
		if c.Op == devio.Write {
			nr = syscall.SYS_WRITE
		}
	case c.Arg != nil:
		b = uintptr(*c.Arg)
	case size > 0:
		b = buf.Addr()
	}
	start := time.Now()
	n, _, e := syscall.Syscall(nr, uintptr(fd), a, b)
	if covered {
		_ = ioctl(kcov.Fd(), kcovDisable, 0)
	}
	r := &devio.CallResult{OK: e == 0, Ret: int64(n), US: time.Since(start).Microseconds()}
	if e != 0 {
		r.Status, r.Message = unix.ErrnoName(e), e.Error()
	}
	switch {
	case c.Op == devio.Read && e == 0:
		r.OutLen = min(int(n), size)
	case c.Op == devio.Ioctl && size > 0 && (buf.Changed() > 0 || e == 0 && (c.Out > 0 || c.Code>>31 != 0)):
		r.OutLen = size
	}
	r.Out, r.Past = devio.Cut(buf.Bytes()[:r.OutLen], maxOut), buf.Past()
	r.Pointers = buf.Pointed(maxOut)
	return r, buf
}
