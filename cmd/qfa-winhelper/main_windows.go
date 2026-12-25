// Command qfa-winhelper runs inside a Windows "debugger" VM. It starts a
// console debugger (kd.exe) and connects its stdin/stdout to a virtio-serial
// port, whose host side is a unix socket that qfa-server drives.
//
//	qfa-winhelper.exe -port org.qfa.kd.0 -- kd.exe -k com:port=com2,baud=115200
//
// The byte 0x03 from the host is not forwarded: it becomes a CTRL_C_EVENT on
// the debugger's (hidden) console, which is how kd breaks into a target over
// KDNET.
//
// With -files, a second port carries files from qfa-server
// (internal/winfiles): -fetch copies one (e.g. a crash dump) before the
// debugger starts, and an HTTP symbol server on 127.0.0.1 forwards to
// qfa-server's persistent symbol cache; "@SYMSRV@" in the debugger's
// arguments becomes its URL.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"qfa/internal/winfiles"
)

// port is a virtio-serial port opened for overlapped I/O, so a pending read
// does not block writes (synchronous handles serialize all I/O).
type port struct {
	h       windows.Handle
	wmu     sync.Mutex
	readEv  windows.Handle
	writeEv windows.Handle
}

func openPort(name string) (*port, error) {
	path, err := windows.UTF16PtrFromString(`\\.\Global\` + name)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for range 100 { // it may have just been plugged in
		h, err = windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	re, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	we, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	return &port{h: h, readEv: re, writeEv: we}, nil
}

func (p *port) io(write bool, b []byte, ev windows.Handle) (int, error) {
	ov := windows.Overlapped{HEvent: ev}
	_ = windows.ResetEvent(ev)
	var n uint32
	var err error
	if write {
		err = windows.WriteFile(p.h, b, &n, &ov)
	} else {
		err = windows.ReadFile(p.h, b, &n, &ov)
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(p.h, &ov, &n, true)
	}
	if err != nil {
		return int(n), err
	}
	return int(n), nil
}

func (p *port) Read(b []byte) (int, error) {
	for {
		n, err := p.io(false, b, p.readEv)
		if err != nil || n > 0 {
			return n, err
		}
	}
}

func (p *port) Write(b []byte) (int, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	total := 0
	for total < len(b) {
		n, err := p.io(true, b[total:], p.writeEv)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "devnode" {
		os.Exit(devnodeMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "procdump" {
		os.Exit(procdumpMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "vbs" {
		os.Exit(vbsMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "ps" {
		os.Exit(psMain())
	}
	if len(os.Args) > 1 && os.Args[1] == "memsearch" {
		os.Exit(memsearchMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "ioctl" {
		os.Exit(ioctlMain())
	}
	if len(os.Args) > 1 && os.Args[1] == "ioctl-run" {
		os.Exit(ioctlRun())
	}
	if len(os.Args) > 1 && os.Args[1] == "module" {
		os.Exit(moduleMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "stacks" {
		os.Exit(stacksMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "trace" {
		os.Exit(traceMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "tail" {
		os.Exit(tailMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "modules" {
		os.Exit(modulesMain())
	}
	portName := flag.String("port", "org.qfa.kd.0", "virtio-serial port name")
	filesName := flag.String("files", "", "virtio-serial port of qfa-server's file service")
	detach := flag.Bool("detach", false, "when the port goes, have the debugger (cdb) let go of its process")
	var fetches []string
	flag.Func("fetch", "HOSTPATH=LOCALPATH: copy a file from qfa-server before starting (repeatable)", func(v string) error {
		fetches = append(fetches, v)
		return nil
	})
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: qfa-winhelper -port NAME -- debugger.exe args...")
		os.Exit(2)
	}
	p, err := openPort(*portName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// kd needs a console to receive Ctrl+C; QGA starts us without one.
	if err := allocConsole(); err != nil {
		fmt.Fprintf(p, "[qfa-winhelper] AllocConsole: %v (break-in via Ctrl+C unavailable)\n", err)
	}
	symsrv := "https://msdl.microsoft.com/download/symbols"
	if *filesName != "" {
		fp, err := openPort(*filesName)
		if err != nil {
			fmt.Fprintf(p, "[qfa-winhelper] %v; symbols come straight from %s\n", err, symsrv)
			if len(fetches) > 0 {
				os.Exit(1)
			}
		} else {
			fc := &files{c: winfiles.NewClient(fp)}
			for _, f := range fetches {
				if err := fc.fetch(p, f); err != nil {
					fmt.Fprintf(p, "[qfa-winhelper] fetch %s: %v\n", f, err)
					os.Exit(1)
				}
			}
			if url, err := fc.serveSymbols(); err != nil {
				fmt.Fprintf(p, "[qfa-winhelper] symbol proxy: %v\n", err)
			} else {
				symsrv = url
			}
		}
	}
	for i := range args {
		args[i] = strings.ReplaceAll(args[i], "@SYMSRV@", symsrv)
	}
	cmd := exec.Command(args[0], args[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cmd.Stdout = p
	cmd.Stderr = p
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(p, "\n[qfa-winhelper] cannot start %s: %v\n", args[0], err)
		os.Exit(1)
	}
	fmt.Fprintf(p, "[qfa-winhelper] started %s (pid %d)\n", args[0], cmd.Process.Pid)
	// Ignore Ctrl+C ourselves; set after the child started, since the flag
	// is inherited.
	_ = setConsoleCtrlHandler(0, true)
	go relayInput(stdin, p, *detach)
	err = cmd.Wait()
	code := 0
	if err != nil {
		code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
	}
	fmt.Fprintf(p, "\n[qfa-winhelper] debugger exited (code %d)\n", code)
	os.Exit(0)
}

var (
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procAllocConsole          = kernel32.NewProc("AllocConsole")
	procSetConsoleCtrlHandler = kernel32.NewProc("SetConsoleCtrlHandler")
	procGenerateConsoleCtrl   = kernel32.NewProc("GenerateConsoleCtrlEvent")
)

func allocConsole() error {
	if r, _, err := procAllocConsole.Call(); r == 0 {
		return err
	}
	return nil
}

func setConsoleCtrlHandler(handler uintptr, add bool) error {
	a := uintptr(0)
	if add {
		a = 1
	}
	if r, _, err := procSetConsoleCtrlHandler.Call(handler, a); r == 0 {
		return err
	}
	return nil
}

// relayInput copies host input to the debugger's stdin, turning each 0x03
// into a CTRL_C_EVENT for every process on our console (kd included).
func relayInput(stdin io.WriteCloser, p io.Reader, detach bool) {
	buf := make([]byte, 4096)
	for {
		n, err := p.Read(buf)
		chunk := buf[:n]
		for len(chunk) > 0 {
			i := bytes.IndexByte(chunk, 0x03)
			if i < 0 {
				_, _ = stdin.Write(chunk)
				break
			}
			if i > 0 {
				_, _ = stdin.Write(chunk[:i])
			}
			procGenerateConsoleCtrl.Call(windows.CTRL_C_EVENT, 0)
			chunk = chunk[i+1:]
		}
		if err != nil {
			if detach {
				procGenerateConsoleCtrl.Call(windows.CTRL_C_EVENT, 0)
				time.Sleep(2 * time.Second)
				_, _ = stdin.Write([]byte("bc *; ~*e r dr7=0\r\nqd\r\n"))
			}
			return
		}
	}
}

// files is the client side of qfa-server's file service; one request at a
// time.
type files struct {
	mu sync.Mutex
	c  *winfiles.Client
}

// fileSink writes a body to a file, seeking over zero runs.
type fileSink struct{ f *os.File }

func (s fileSink) Write(b []byte) (int, error) { return s.f.Write(b) }
func (s fileSink) Zeros(n int64) error {
	_, err := s.f.Seek(n, io.SeekCurrent)
	return err
}

// fetch copies HOSTPATH=LOCALPATH from qfa-server.
func (fc *files) fetch(con io.Writer, spec string) error {
	src, dst, ok := strings.Cut(spec, "=")
	if !ok {
		return errors.New("want HOSTPATH=LOCALPATH")
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	start := time.Now()
	r, err := fc.c.Get(src)
	if err != nil {
		return err
	}
	if r.Status != 200 {
		_, _ = fc.c.Body(nil)
		return fmt.Errorf("status %d", r.Status)
	}
	f, err := os.Create(dst)
	if err != nil {
		_, _ = fc.c.Body(nil)
		return err
	}
	fmt.Fprintf(con, "[qfa-winhelper] fetching %s (%d MiB)\n", dst, r.Size>>20)
	n, err := fc.c.Body(fileSink{f})
	if err == nil {
		err = f.Truncate(r.Size) // a trailing zero run was only seeked over
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != r.Size {
		err = fmt.Errorf("short transfer: %d of %d bytes", n, r.Size)
	}
	if err != nil {
		return err
	}
	secs := time.Since(start).Seconds()
	fmt.Fprintf(con, "[qfa-winhelper] fetched %s in %.1fs\n", dst, secs)
	return nil
}

// tolerantSink keeps draining the body after the HTTP client went away, so
// the port stays in step.
type tolerantSink struct {
	w   io.Writer
	err error
}

func (s *tolerantSink) Write(b []byte) (int, error) {
	if s.err == nil {
		_, s.err = s.w.Write(b)
	}
	return len(b), nil
}

func (s *tolerantSink) Zeros(n int64) error {
	if s.err == nil {
		s.err = winfiles.WriterSink{W: s.w}.Zeros(n)
	}
	return nil
}

// serveSymbols starts the local symbol server and returns its URL.
func (fc *files) serveSymbols() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rest, ok := strings.CutPrefix(req.URL.Path, "/sym/")
		if !ok || (req.Method != "GET" && req.Method != "HEAD") {
			http.NotFound(w, req)
			return
		}
		fc.mu.Lock()
		defer fc.mu.Unlock()
		r, err := fc.c.Get("sym/" + rest)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if r.Status != 200 {
			_, _ = fc.c.Body(nil)
			w.WriteHeader(r.Status)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(r.Size, 10))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		var sink winfiles.Sink
		if req.Method == "GET" {
			sink = &tolerantSink{w: w}
		}
		_, _ = fc.c.Body(sink)
	})
	go func() { _ = http.Serve(ln, h) }()
	return "http://" + ln.Addr().String() + "/sym", nil
}
