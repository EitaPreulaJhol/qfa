package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The core of a live process, as the kernel would write it: every thread
// is stopped (ptrace) while its registers and the memory are copied, then
// goes on.

const page = 4096

const (
	ntPRStatus = 1
	ntFPRegs   = 2
	ntPRPSInfo = 3
	ntAuxv     = 6
	ntXState   = 0x202
	ntFile     = 0x46494c45
)

var le = binary.LittleEndian

type result struct {
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	Threads int    `json:"threads"`
	Bytes   int64  `json:"bytes"`
}

type thread struct {
	tid                int
	sig                int // to deliver when it goes on
	regs, fpregs, xsav []byte
}

type mapping struct {
	start, end, off uint64
	perms, path     string
	used            bool // some of it is in memory or swap
	dontDump        bool
}

type segment struct {
	start, end uint64
	flags      uint32
	size       uint64 // bytes dumped, from start
	off        int64
}

func dumpProcess(pid int, out string, mini bool) (res *result, err error) {
	runtime.LockOSThread() // a tracer is a thread
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		return nil, fmt.Errorf("no process %d", pid)
	}
	threads, err := stop(pid)
	defer func() {
		for _, t := range threads {
			_, _, _ = unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(t.tid), 0, uintptr(t.sig), 0, 0)
		}
	}()
	if err != nil {
		return nil, err
	}
	for i := range threads {
		if err := threads[i].registers(); err != nil {
			return nil, fmt.Errorf("registers of thread %d: %w", threads[i].tid, err)
		}
	}
	maps, err := mappings(pid)
	if err != nil {
		return nil, err
	}
	if len(maps) == 0 {
		return nil, fmt.Errorf("process %d has no memory (a kernel thread or a zombie)", pid)
	}
	segs := segments(pid, maps, mini)
	if len(segs) >= 0xffff {
		return nil, fmt.Errorf("process %d has too many mappings (%d)", pid, len(segs))
	}
	notes := noteSegment(pid, threads, maps)

	off := int64(64 + 56*(len(segs)+1))
	notesAt := off
	off = (off + int64(len(notes)) + page - 1) &^ (page - 1)
	for i := range segs {
		segs[i].off = off
		off += int64(segs[i].size)
	}
	var fs unix.Statfs_t
	if unix.Statfs(filepath.Dir(out), &fs) == nil {
		if free := int64(fs.Bavail) * fs.Bsize; free < off+64<<20 {
			return nil, fmt.Errorf("not enough disk in the guest: the dump takes %d MiB, %s has %d MiB free", off>>20, filepath.Dir(out), free>>20)
		}
	}
	f, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	w := bufio.NewWriterSize(f, 1<<20)
	w.Write(elfHeader(segs, notesAt, len(notes)))
	w.Write(notes)
	w.Write(make([]byte, (page-(int(notesAt)+len(notes))%page)%page))
	buf := make([]byte, 256*page)
	for _, s := range segs {
		for at := uint64(0); at < s.size; {
			b := buf[:min(uint64(len(buf)), s.size-at)]
			if _, err := mem.ReadAt(b, int64(s.start+at)); err != nil {
				// Some page cannot be read (past a file's end): the rest can.
				for p := 0; p < len(b); p += page {
					if _, err := mem.ReadAt(b[p:p+page], int64(s.start+at)+int64(p)); err != nil {
						clear(b[p : p+page])
					}
				}
			}
			if _, err := w.Write(b); err != nil {
				return nil, err
			}
			at += uint64(len(b))
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	return &result{PID: pid, Name: comm(pid), Threads: len(threads), Bytes: off}, nil
}

// stop attaches to every thread of pid, the main one first, and stops it.
func stop(pid int) ([]thread, error) {
	var out []thread
	have := map[int]bool{}
	for {
		dirs, _ := filepath.Glob(fmt.Sprintf("/proc/%d/task/*", pid))
		tids := []int{}
		for _, d := range dirs {
			if tid, _ := strconv.Atoi(filepath.Base(d)); !have[tid] {
				tids = append(tids, tid)
			}
		}
		if len(tids) == 0 {
			break
		}
		slices.SortFunc(tids, func(a, b int) int {
			if a == pid {
				return -1
			} else if b == pid {
				return 1
			}
			return a - b
		})
		for _, tid := range tids {
			have[tid] = true
			if err := ptrace(unix.PTRACE_SEIZE, tid, 0, 0); err != nil {
				if err == unix.ESRCH && tid != pid {
					continue // it ended
				}
				if err == unix.EPERM {
					return out, fmt.Errorf("cannot trace process %d (a kernel thread, a zombie, or under a debugger already): %w", pid, err)
				}
				return out, fmt.Errorf("trace thread %d: %w", tid, err)
			}
			if err := ptrace(unix.PTRACE_INTERRUPT, tid, 0, 0); err != nil && err != unix.ESRCH {
				return out, err
			}
			var ws unix.WaitStatus
			_, err := unix.Wait4(tid, &ws, unix.WALL, nil)
			for err == unix.EINTR {
				_, err = unix.Wait4(tid, &ws, unix.WALL, nil)
			}
			if err != nil || !ws.Stopped() {
				continue // it ended
			}
			t := thread{tid: tid}
			if int(ws)>>16 != unix.PTRACE_EVENT_STOP {
				t.sig = int(ws.StopSignal()) // a signal was on its way: deliver it later
			}
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("process %d ended", pid)
	}
	return out, nil
}

func ptrace(req, pid int, addr, data uintptr) error {
	if _, _, e := unix.Syscall6(unix.SYS_PTRACE, uintptr(req), uintptr(pid), addr, data, 0, 0); e != 0 {
		return e
	}
	return nil
}

func (t *thread) registers() error {
	get := func(set uintptr, size int) ([]byte, error) {
		b := make([]byte, size)
		iov := unix.Iovec{Base: &b[0], Len: uint64(size)}
		_, _, e := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETREGSET, uintptr(t.tid), set, uintptr(unsafe.Pointer(&iov)), 0, 0)
		if e != 0 {
			return nil, e
		}
		return b[:iov.Len], nil
	}
	var err error
	if t.regs, err = get(ntPRStatus, 27*8); err != nil {
		return err
	}
	t.fpregs, _ = get(ntFPRegs, 512)
	t.xsav, _ = get(ntXState, 64<<10)
	return nil
}

func mappings(pid int) ([]mapping, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/smaps", pid))
	if err != nil {
		return nil, err
	}
	return parseSmaps(b), nil
}

func parseSmaps(b []byte) []mapping {
	var out []mapping
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if key, ok := strings.CutSuffix(f[0], ":"); ok {
			if len(out) == 0 {
				continue
			}
			m := &out[len(out)-1]
			switch key {
			case "Rss", "Swap":
				m.used = m.used || len(f) > 1 && f[1] != "0"
			case "VmFlags":
				// dd: the program asked for no dump; io, pf: device memory.
				m.dontDump = slices.Contains(f, "dd") || slices.Contains(f, "io") || slices.Contains(f, "pf")
			}
			continue
		}
		lo, hi, ok := strings.Cut(f[0], "-")
		if !ok || len(f) < 5 {
			continue
		}
		m := mapping{perms: f[1]}
		m.start, _ = strconv.ParseUint(lo, 16, 64)
		m.end, _ = strconv.ParseUint(hi, 16, 64)
		m.off, _ = strconv.ParseUint(f[2], 16, 64)
		if i := strings.IndexAny(line, "/["); i >= 0 && len(f) > 5 {
			m.path = line[i:]
		}
		out = append(out, m)
	}
	return out
}

// segments decides what of each mapping goes into the dump.
func segments(pid int, maps []mapping, mini bool) []segment {
	pm, _ := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if pm != nil {
		defer pm.Close()
	}
	var out []segment
	for _, m := range maps {
		if m.path == "[vsyscall]" {
			continue
		}
		s := segment{start: m.start, end: m.end}
		for i, c := range []uint32{4, 2, 1} { // PF_R, PF_W, PF_X
			if m.perms[i] != '-' {
				s.flags |= c
			}
		}
		file := strings.HasPrefix(m.path, "/")
		switch {
		case s.flags&4 == 0, m.dontDump, strings.HasPrefix(m.path, "[vvar"),
			strings.HasPrefix(m.path, "/dev/") && !strings.HasPrefix(m.path, "/dev/shm/") && !strings.HasPrefix(m.path, "/dev/zero"):
			out = append(out, s)
		case file && mini && s.flags&2 == 0:
			if m.off == 0 {
				s.size = min(page, m.end-m.start) // the ELF header names the build
			}
			out = append(out, s)
		case file || m.perms[3] == 's':
			s.size = m.end - m.start
			out = append(out, s)
		case !m.used:
			out = append(out, s)
		default:
			out = append(out, anonymous(pm, s)...)
		}
	}
	return out
}

// anonymous splits a mapping where a megabyte or more was never touched
// (reserved heaps, thread stacks), so that the dump does not carry it.
func anonymous(pm *os.File, s segment) []segment {
	const gap = 256 // pages
	whole := s
	whole.size = s.end - s.start
	n := (s.end - s.start) / page
	if pm == nil || n < gap {
		return []segment{whole}
	}
	var out []segment
	add := func(lo, hi uint64, dump bool) {
		if lo == hi {
			return
		}
		g := segment{start: s.start + lo*page, end: s.start + hi*page, flags: s.flags}
		if dump {
			g.size = (hi - lo) * page
		}
		out = append(out, g)
	}
	begin, last, open := uint64(0), uint64(0), false // the current run and the end of what it uses
	done := uint64(0)
	buf := make([]byte, 64<<10)
	for at := uint64(0); at < n; {
		b := buf[:min(uint64(len(buf)), (n-at)*8)]
		if _, err := pm.ReadAt(b, int64(s.start/page+at)*8); err != nil {
			return []segment{whole}
		}
		for i := 0; i < len(b); i += 8 {
			p := at + uint64(i/8)
			if le.Uint64(b[i:])>>62 == 0 { // neither present nor swapped
				continue
			}
			if !open {
				begin, open = p, true
			} else if p-last >= gap {
				add(done, begin, false)
				add(begin, last, true)
				done, begin = last, p
			}
			last = p + 1
		}
		at += uint64(len(b) / 8)
	}
	if open {
		add(done, begin, false)
		add(begin, last, true)
		done = last
	}
	add(done, n, false)
	return out
}

func elfHeader(segs []segment, notesAt int64, notesLen int) []byte {
	b := []byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	b = le.AppendUint16(b, 4)    // ET_CORE
	b = le.AppendUint16(b, 0x3e) // x86-64
	b = le.AppendUint32(b, 1)
	b = le.AppendUint64(b, 0)
	b = le.AppendUint64(b, 64) // program headers
	b = le.AppendUint64(b, 0)
	b = le.AppendUint32(b, 0)
	for _, v := range []uint16{64, 56, uint16(len(segs) + 1), 0, 0, 0} {
		b = le.AppendUint16(b, v)
	}
	ph := func(typ, flags uint32, off int64, va, fsize, msize, align uint64) {
		b = le.AppendUint32(b, typ)
		b = le.AppendUint32(b, flags)
		for _, v := range []uint64{uint64(off), va, 0, fsize, msize, align} {
			b = le.AppendUint64(b, v)
		}
	}
	ph(4, 0, notesAt, 0, uint64(notesLen), 0, 4) // PT_NOTE
	for _, s := range segs {
		ph(1, s.flags, s.off, s.start, s.size, s.end-s.start, page) // PT_LOAD
	}
	return b
}

func noteSegment(pid int, threads []thread, maps []mapping) []byte {
	var b []byte
	note := func(name string, typ uint32, data []byte) {
		if len(data) == 0 {
			return
		}
		b = le.AppendUint32(b, uint32(len(name)+1))
		b = le.AppendUint32(b, uint32(len(data)))
		b = le.AppendUint32(b, typ)
		b = append(append(b, name...), make([]byte, 4-len(name)%4)...)
		b = append(append(b, data...), make([]byte, (4-len(data)%4)%4)...)
	}
	st := procStat(pid)
	for i, t := range threads {
		pr := make([]byte, 336) // struct elf_prstatus
		for j, v := range []int{t.tid, st.ppid, st.pgrp, st.sid} {
			le.PutUint32(pr[32+4*j:], uint32(v))
		}
		copy(pr[112:], t.regs)
		if len(t.fpregs) > 0 {
			le.PutUint32(pr[328:], 1)
		}
		note("CORE", ntPRStatus, pr)
		if i == 0 {
			ps := make([]byte, 136) // struct elf_prpsinfo
			ps[1] = 'S'
			le.PutUint32(ps[16:], uint32(st.uid))
			le.PutUint32(ps[20:], uint32(st.gid))
			for j, v := range []int{pid, st.ppid, st.pgrp, st.sid} {
				le.PutUint32(ps[24+4*j:], uint32(v))
			}
			copy(ps[40:55], comm(pid))
			cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			copy(ps[56:135], bytes.TrimRight(bytes.ReplaceAll(cmd, []byte{0}, []byte{' '}), " "))
			note("CORE", ntPRPSInfo, ps)
			auxv, _ := os.ReadFile(fmt.Sprintf("/proc/%d/auxv", pid))
			note("CORE", ntAuxv, auxv)
			note("CORE", ntFile, fileNote(maps))
		}
		note("CORE", ntFPRegs, t.fpregs)
		note("LINUX", ntXState, t.xsav)
	}
	return b
}

func fileNote(maps []mapping) []byte {
	var n uint64
	var ranges, names []byte
	for _, m := range maps {
		if !strings.HasPrefix(m.path, "/") {
			continue
		}
		n++
		for _, v := range []uint64{m.start, m.end, m.off / page} {
			ranges = le.AppendUint64(ranges, v)
		}
		names = append(append(names, m.path...), 0)
	}
	b := le.AppendUint64(le.AppendUint64(nil, n), page)
	return append(append(b, ranges...), names...)
}

type stat struct{ ppid, pgrp, sid, uid, gid int }

func procStat(pid int) (s stat) {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if i := bytes.LastIndexByte(b, ')'); i >= 0 { // the name may hold anything
		_, _ = fmt.Sscan(string(b[i+4:]), &s.ppid, &s.pgrp, &s.sid)
	}
	var u unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d", pid), &u) == nil {
		s.uid, s.gid = int(u.Uid), int(u.Gid)
	}
	return s
}
