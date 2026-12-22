package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"qfa/internal/fuzz"
)

// The fuzzer of fuzz_run, in a throwaway clone of the VM:
//
//	qfa-linhelper cover REGEXP FILE
//	qfa-linhelper fuzz DIR
//
// DIR has config.json and corpus; ready.json is written to it, and it begins
// when DIR/go is there. Everything
// else goes through the shared memory (package fuzz).

const (
	kcovInit    = 0x80086301 // KCOV_INIT_TRACE
	kcovEnable  = 0x6364
	kcovDisable = 0x6365
	kcovWords   = 1 << 18
	tracePC     = 0
	traceCmp    = 1
)

type fuzzer struct {
	cfg    fuzz.Config
	dir    string
	shared []byte
	kcov   *os.File // nil: no coverage
	cover  []uint64
	funcs  []span // to count; nil: all code
	edges  map[uint64]struct{}
	corpus [][]byte
	logLen int
	null   *os.File
}

type span struct{ start, end uint64 }

func (f *fuzzer) word(i int) *uint64 { return (*uint64)(unsafe.Pointer(&f.shared[i*8])) }
func (f *fuzzer) set(i int, v uint64) {
	atomic.StoreUint64(f.word(i), v)
}

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

// kcovExec runs a command with coverage on: it stays on across exec, for
// the calling thread, which becomes the new program's only one.
func kcovExec(mode string, argv []string) error {
	runtime.LockOSThread()
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	syscall.CloseOnExec(3)
	n, _ := strconv.Atoi(mode)
	if err := ioctl(3, kcovEnable, uintptr(n)); err != nil {
		return fmt.Errorf("KCOV_ENABLE: %w", err)
	}
	return syscall.Exec(path, argv, os.Environ())
}

func fuzzMain(dir string) error {
	f := &fuzzer{dir: dir, edges: map[uint64]struct{}{}}
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &f.cfg); err != nil {
		return err
	}
	if b, err = os.ReadFile(filepath.Join(dir, "corpus")); err != nil {
		return err
	}
	corpus, err := fuzz.Records(b)
	if err != nil {
		return err
	}
	if f.null, err = os.OpenFile("/dev/null", os.O_RDWR, 0); err != nil {
		return err
	}
	// Stop at the first sign of trouble: an oops that only kills the
	// process would lose the input, and KASAN reports once per boot.
	for k, v := range map[string]string{"panic": "0", "panic_on_oops": "1", "softlockup_panic": "1", "panic_on_warn": map[bool]string{true: "1", false: "0"}[f.cfg.Warnings]} {
		_ = os.WriteFile("/proc/sys/kernel/"+k, []byte(v), 0)
	}
	// Locked pages may still move in memory: not these.
	_ = os.WriteFile("/proc/sys/vm/compact_unevictable_allowed", []byte("0"), 0)

	ready := fuzz.Ready{}
	if ready.Pages, err = f.share(); err != nil {
		return err
	}
	if err := f.openKCOV(); err != nil {
		ready.Why = err.Error()
	} else {
		ready.KCOV = true
	}
	if f.cfg.Cover != "" {
		if f.funcs, err = readSpans(f.cfg.Cover); err != nil {
			return err
		}
	}
	f.set(fuzz.HMagic, fuzz.Magic)
	f.set(fuzz.HState, fuzz.Running)
	if b, err = json.Marshal(ready); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ready.tmp"), b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, "ready.tmp"), filepath.Join(dir, "ready.json")); err != nil {
		return err
	}
	// Not before qfa knows where the memory is.
	for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "go")); err == nil {
			break
		}
		if time.Now().After(end) {
			return errors.New("qfa did not say go")
		}
	}
	runtime.LockOSThread() // KCOV is per thread
	err = f.loop(corpus)
	f.set(fuzz.HState, fuzz.Done)
	if err == nil {
		time.Sleep(3 * time.Second) // the memory goes with the process
	}
	return err
}

func (f *fuzzer) share() ([]uint64, error) {
	const populate, locked = 0x8000, 0x2000
	var err error
	if f.shared, err = syscall.Mmap(-1, 0, fuzz.SharedLen, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANONYMOUS|populate|locked); err != nil {
		return nil, fmt.Errorf("shared memory: %w", err)
	}
	if err := syscall.Mlock(f.shared); err != nil {
		return nil, fmt.Errorf("mlock: %w", err)
	}
	pm, err := os.Open("/proc/self/pagemap")
	if err != nil {
		return nil, err
	}
	defer pm.Close()
	var pages []uint64
	for off := 0; off < len(f.shared); off += fuzz.PageSize {
		f.shared[off] = 0 // present, whatever populate did
		var e [8]byte
		if _, err := pm.ReadAt(e[:], int64(uintptr(unsafe.Pointer(&f.shared[off]))/fuzz.PageSize*8)); err != nil {
			return nil, fmt.Errorf("pagemap: %w", err)
		}
		v := binary.LittleEndian.Uint64(e[:])
		pfn := v & (1<<55 - 1)
		if v>>63 == 0 || pfn == 0 {
			return nil, errors.New("pagemap hides physical addresses (not root?)")
		}
		pages = append(pages, pfn*fuzz.PageSize)
	}
	return pages, nil
}

func (f *fuzzer) openKCOV() error {
	k, err := openKCOV()
	if err != nil {
		return err
	}
	if f.cover, err = mapKCOV(k); err != nil {
		return err
	}
	f.kcov = k
	return nil
}

func openKCOV() (*os.File, error) {
	if _, err := os.Stat("/sys/kernel/debug/tracing"); err != nil {
		_ = syscall.Mount("none", "/sys/kernel/debug", "debugfs", 0, "")
	}
	k, err := os.OpenFile("/sys/kernel/debug/kcov", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("the kernel has no KCOV (qfa kernel preset fuzz)")
	}
	return k, nil
}

// mapKCOV is k's buffer: a count, then what it counts.
func mapKCOV(k *os.File) ([]uint64, error) {
	if err := ioctl(k.Fd(), kcovInit, kcovWords); err != nil {
		return nil, fmt.Errorf("KCOV: %w", err)
	}
	b, err := syscall.Mmap(int(k.Fd()), 0, kcovWords*8, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("KCOV: %w", err)
	}
	return unsafe.Slice((*uint64)(unsafe.Pointer(&b[0])), kcovWords), nil
}

// coverMain writes the code of the functions that match to a file, once per
// clone: reading /proc/kallsyms takes most of a minute on an emulated VM
// with KASAN.
func coverMain(re, file string) error {
	list, err := coverSpans(re)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return fmt.Errorf("cover: no function in /proc/kallsyms matches %q (is the module loaded?)", re)
	}
	var b []byte
	for _, s := range list {
		b = binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(b, s.start), s.end)
	}
	return os.WriteFile(file, b, 0o600)
}

func readSpans(file string) ([]span, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []span
	for ; len(b) >= 16; b = b[16:] {
		out = append(out, span{binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])})
	}
	return out, nil
}

// coverSpans is the code of the functions whose "name [module]" matches.
func coverSpans(re string) ([]span, error) {
	x, err := regexp.Compile(re)
	if err != nil {
		return nil, fmt.Errorf("cover: %w", err)
	}
	k, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil, err
	}
	defer k.Close()
	type sym struct {
		addr uint64
		want bool
	}
	var syms []sym
	for sc := bufio.NewScanner(k); sc.Scan(); {
		p := strings.Fields(sc.Text())
		if len(p) < 3 {
			continue
		}
		if a, _ := strconv.ParseUint(p[0], 16, 64); a >= 1<<63 {
			syms = append(syms, sym{a, strings.ContainsAny(p[1], "tTwW") && x.MatchString(strings.Join(p[2:], " "))})
		}
	}
	slices.SortStableFunc(syms, func(a, b sym) int { return cmp.Compare(a.addr, b.addr) })
	var out []span
	for i, s := range syms {
		if !s.want || len(out) > 0 && out[len(out)-1].start == s.addr {
			continue
		}
		end := s.addr + 4096
		for _, n := range syms[i+1:] {
			if n.addr > s.addr {
				end = min(end, n.addr)
				break
			}
		}
		out = append(out, span{s.addr, end})
	}
	return out, nil
}

func (f *fuzzer) counts(pc uint64) bool {
	if f.funcs == nil {
		return true
	}
	i, exact := slices.BinarySearchFunc(f.funcs, pc, func(s span, pc uint64) int { return cmp.Compare(s.start, pc) })
	return exact || i > 0 && pc < f.funcs[i-1].end
}

// run runs an input; new: it took a way through the kernel not seen before.
func (f *fuzzer) run(in []byte, mode int) (fresh bool, err error) {
	copy(f.shared[fuzz.InputOff:], in)
	f.set(fuzz.HInputLen, uint64(len(in)))
	if f.cover != nil {
		atomic.StoreUint64(&f.cover[0], 0)
	}
	if f.cfg.Device != "" {
		err = f.runDevice(in, mode)
	} else {
		err = f.runCommand(in, mode)
	}
	atomic.AddUint64(f.word(fuzz.HExecs), 1)
	if err != nil || f.cover == nil || mode != tracePC {
		return false, err
	}
	prev := uint64(0)
	n := min(atomic.LoadUint64(&f.cover[0]), kcovWords-1)
	for _, pc := range f.cover[1 : 1+n] {
		if !f.counts(pc) {
			continue
		}
		e := maphash.Comparable(edgeSeed, [2]uint64{prev, pc})
		prev = pc
		if _, ok := f.edges[e]; !ok {
			f.edges[e] = struct{}{}
			fresh = true
		}
	}
	f.set(fuzz.HEdges, uint64(len(f.edges)))
	return fresh, nil
}

var edgeSeed = maphash.MakeSeed()

func (f *fuzzer) runDevice(in []byte, mode int) error {
	path, err := syscall.BytePtrFromString(f.cfg.Device)
	if err != nil {
		return err
	}
	ops := fuzz.ParseOps(in, len(f.cfg.Ioctls))
	buf := make([]byte, 64<<10)
	// Raw system calls and no work of our own while coverage is on.
	if f.kcov != nil {
		if err := ioctl(f.kcov.Fd(), kcovEnable, uintptr(mode)); err != nil {
			return fmt.Errorf("KCOV_ENABLE: %w", err)
		}
	}
	fd, _, e := syscall.Syscall6(syscall.SYS_OPENAT, ^uintptr(99), uintptr(unsafe.Pointer(path)), syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0, 0, 0)
	if e == syscall.EACCES || e == syscall.EINVAL {
		fd, _, e = syscall.Syscall6(syscall.SYS_OPENAT, ^uintptr(99), uintptr(unsafe.Pointer(path)), syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0, 0, 0)
	}
	if e == 0 {
		for _, o := range ops {
			n := copy(buf, o.Data)
			clear(buf[n:min(len(buf), n+4096)])
			p := uintptr(unsafe.Pointer(&buf[0]))
			switch i := int(o.Call); {
			case i < len(f.cfg.Ioctls) && o.Scalar:
				_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(f.cfg.Ioctls[i]), uintptr(o.Arg()))
			case i < len(f.cfg.Ioctls):
				_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(f.cfg.Ioctls[i]), p)
			case i == len(f.cfg.Ioctls):
				_, _, _ = syscall.Syscall(syscall.SYS_WRITE, fd, p, uintptr(n))
			default:
				_, _, _ = syscall.Syscall(syscall.SYS_READ, fd, p, uintptr(n))
			}
		}
		_, _, _ = syscall.Syscall(syscall.SYS_CLOSE, fd, 0, 0)
	}
	if f.kcov != nil {
		_ = ioctl(f.kcov.Fd(), kcovDisable, 0)
	}
	runtime.KeepAlive(buf)
	if e != 0 && e != syscall.EBUSY && e != syscall.EAGAIN && e != syscall.ENOMEM {
		return fmt.Errorf("open %s: %w", f.cfg.Device, e)
	}
	return nil
}

func (f *fuzzer) runCommand(in []byte, mode int) error {
	file := filepath.Join(f.dir, "input")
	argv, stdin := slices.Clone(f.cfg.Command), true
	for i, a := range argv {
		if strings.Contains(a, "@@") {
			argv[i], stdin = strings.ReplaceAll(a, "@@", file), false
		}
	}
	if err := os.WriteFile(file, in, 0o644); err != nil {
		return err
	}
	c := exec.Command(argv[0], argv[1:]...)
	if f.kcov != nil {
		c = exec.Command("/proc/self/exe", append([]string{"kcov-exec", strconv.Itoa(mode)}, argv...)...)
		c.ExtraFiles = []*os.File{f.kcov}
	}
	c.Stdin, c.Stdout, c.Stderr, c.Dir = f.null, f.null, f.null, "/"
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if stdin {
		r, err := os.Open(file)
		if err != nil {
			return err
		}
		defer r.Close()
		c.Stdin = r
	}
	if err := c.Start(); err != nil {
		return err
	}
	t := time.AfterFunc(time.Duration(f.cfg.TimeoutMS)*time.Millisecond, func() {
		atomic.AddUint64(f.word(fuzz.HTimeouts), 1)
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	})
	_ = c.Wait()
	t.Stop()
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL) // what it left behind
	return nil
}

// comparisons is what the kernel compared during the last run (traceCmp).
func (f *fuzzer) comparisons() []fuzz.Cmp {
	var out []fuzz.Cmp
	n := min(atomic.LoadUint64(&f.cover[0]), (kcovWords-1)/4)
	for i := range n {
		r := f.cover[1+i*4 : 5+i*4] // type, args, pc
		if f.counts(r[3]) {
			out = append(out, fuzz.Cmp{Size: 1 << (r[0] >> 1 & 3), Const: r[0]&1 != 0, A: r[1], B: r[2]})
		}
	}
	return out
}

func (f *fuzzer) loop(corpus [][]byte) error {
	end := time.Now().Add(time.Duration(f.cfg.Seconds) * time.Second)
	var hints [][]byte
	m := &fuzz.Mutator{R: rand.New(rand.NewPCG(f.cfg.Seed, 1)), Dict: f.cfg.Dict, MaxLen: f.cfg.MaxLen, Ioctls: -1}
	if f.cfg.Device != "" {
		m.Ioctls = len(f.cfg.Ioctls)
	}
	keep := func(in []byte) error {
		in = slices.Clone(in)
		f.corpus = append(f.corpus, in)
		f.set(fuzz.HCorpus, uint64(len(f.corpus)))
		if f.cover == nil || len(hints) > 10000 {
			return nil
		}
		if _, err := f.run(in, traceCmp); err != nil {
			if errors.Is(err, syscall.ENOTSUP) {
				return nil // no CONFIG_KCOV_ENABLE_COMPARISONS
			}
			return err
		}
		hints = append(hints, m.Hints(in, f.comparisons(), 1000)...)
		return nil
	}
	for _, in := range corpus {
		if _, err := f.run(in, tracePC); err != nil {
			return err
		}
		if f.cfg.Replay {
			continue
		}
		if err := keep(in); err != nil {
			return err
		}
	}
	if f.cfg.Replay {
		return nil
	}
	if len(f.corpus) == 0 {
		f.corpus = [][]byte{{}}
	}
	pick := func() []byte {
		n := len(f.corpus)
		if m.R.IntN(2) == 0 { // what was found last leads on
			return f.corpus[n-1-m.R.IntN(min(n, 8))]
		}
		return f.corpus[m.R.IntN(n)]
	}
	for i := 0; time.Now().Before(end); i++ {
		var in []byte
		if len(hints) > 0 && i%2 == 0 {
			in, hints = hints[len(hints)-1], hints[:len(hints)-1]
		} else {
			in = m.Mutate(pick(), pick())
		}
		in = in[:min(len(in), f.cfg.MaxLen)]
		fresh, err := f.run(in, tracePC)
		if err != nil {
			return err
		}
		if !fresh {
			continue
		}
		rec := fuzz.AppendRecord(nil, in)
		if f.logLen+len(rec) > fuzz.LogSize {
			return nil // full: qfa starts another round
		}
		copy(f.shared[fuzz.LogOff+f.logLen:], rec)
		f.logLen += len(rec)
		f.set(fuzz.HLogLen, uint64(f.logLen))
		if err := keep(in); err != nil {
			return err
		}
	}
	return nil
}
