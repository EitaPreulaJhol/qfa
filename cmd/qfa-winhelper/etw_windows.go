package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"qfa/internal/etw"
)

// Event Tracing for Windows, as much of it as "trace" needs.

var (
	tdh                  = windows.NewLazySystemDLL("tdh.dll")
	procStartTrace       = advapi32.NewProc("StartTraceW")
	procControlTrace     = advapi32.NewProc("ControlTraceW")
	procEnableTrace      = advapi32.NewProc("EnableTraceEx2")
	procTraceSet         = advapi32.NewProc("TraceSetInformation")
	procTraceQuery       = advapi32.NewProc("TraceQueryInformation")
	procOpenTrace        = advapi32.NewProc("OpenTraceW")
	procProcessTrace     = advapi32.NewProc("ProcessTrace")
	procCloseTrace       = advapi32.NewProc("CloseTrace")
	procTdhProviders     = tdh.NewProc("TdhEnumerateProviders")
	procTdhEventInfo     = tdh.NewProc("TdhGetEventInformation")
	procTdhMapInfo       = tdh.NewProc("TdhGetEventMapInformation")
	procTdhFormat        = tdh.NewProc("TdhFormatProperty")
	errInsufficientSpace = windows.ERROR_INSUFFICIENT_BUFFER
)

// traceProperties is EVENT_TRACE_PROPERTIES, with room for the names.
type traceProperties struct {
	size, provider                          uint32
	history                                 uint64
	timestamp                               int64
	guid                                    etw.GUID
	clock, flags                            uint32
	bufferKB, minBuffers, maxBuffers, maxMB uint32
	mode, flushTimer, enable                uint32
	age                                     int32
	buffers, freeBuffers, lost, written     uint32
	logBuffersLost, realTimeLost            uint32
	thread                                  uintptr
	fileOffset, nameOffset                  uint32
	name, file                              [1024]uint16
}

// win32 is the error of a function that returns one.
func win32(r uintptr) error {
	if r == 0 {
		return nil
	}
	return windows.Errno(r)
}

func newProperties(file string) *traceProperties {
	p := &traceProperties{clock: 1, flags: 0x20000} // the performance counter; WNODE_FLAG_TRACED_GUID
	p.size = uint32(unsafe.Sizeof(*p))
	p.nameOffset = uint32(unsafe.Offsetof(p.name))
	p.fileOffset = uint32(unsafe.Offsetof(p.file))
	if u, err := windows.UTF16FromString(file); err == nil {
		copy(p.file[:len(p.file)-1], u)
	}
	return p
}

// stopTrace ends a session by name; its counters are in the result.
func stopTrace(name string) (*traceProperties, error) {
	p := newProperties("")
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTrace.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(p)), 1)
	return p, win32(r)
}

// startTrace starts a session of its own for kernel events and others.
func startTrace(name, file string, maxMB int, groups []etw.Group, stacks bool) (uint64, error) {
	_, _ = stopTrace(name) // of a helper that was killed
	p := newProperties(file)
	p.bufferKB, p.minBuffers, p.maxBuffers, p.maxMB = 256, 64, 256, uint32(maxMB)
	p.mode = 0x1 | 0x02000000 // a file up to maxMB; the system's events
	p.enable = etw.FlagsAlways
	for _, g := range groups {
		p.enable |= g.Flags
		if g.Threads {
			p.enable |= 0x10 // context switches
		}
	}
	var h uint64
	n, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(p)))
	if err := win32(r); err != nil {
		return 0, fmt.Errorf("StartTrace: %w", err)
	}
	fail := func(what string, err error) (uint64, error) {
		_, _ = stopTrace(name)
		return 0, fmt.Errorf("%s: %w", what, err)
	}
	if stacks {
		var ids []etw.ClassicEvent
		for _, g := range groups {
			ids = append(ids, g.Stacks...)
		}
		if len(ids) > 0 {
			r, _, _ = procTraceSet.Call(uintptr(h), 3, uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids))*unsafe.Sizeof(ids[0])) // TraceStackTracingInfo
			if err := win32(r); err != nil {
				return fail("stacks", err)
			}
		}
	}
	// Some kernel events are only in the larger set of flags.
	if slices.ContainsFunc(groups, func(g etw.Group) bool { return g.Mask[1] != 0 }) {
		var masks [8]uint32
		var got uint32
		r, _, _ = procTraceQuery.Call(uintptr(h), 4, uintptr(unsafe.Pointer(&masks)), unsafe.Sizeof(masks), uintptr(unsafe.Pointer(&got))) // TraceSystemTraceEnableFlagsInfo
		if err := win32(r); err != nil {
			return fail("the kernel's flags", err)
		}
		for _, g := range groups {
			masks[g.Mask[0]] |= g.Mask[1]
		}
		r, _, _ = procTraceSet.Call(uintptr(h), 4, uintptr(unsafe.Pointer(&masks)), unsafe.Sizeof(masks))
		if err := win32(r); err != nil {
			return fail("the kernel's flags", err)
		}
	}
	return h, nil
}

// quietTrace turns off the events that the end of a session, when the kernel
// lists all it has open, would make very many of.
func quietTrace(h uint64) error {
	var masks [8]uint32
	var got uint32
	r, _, _ := procTraceQuery.Call(uintptr(h), 4, uintptr(unsafe.Pointer(&masks)), unsafe.Sizeof(masks), uintptr(unsafe.Pointer(&got)))
	if err := win32(r); err != nil {
		return err
	}
	masks = [8]uint32{masks[0] & (etw.FlagsAlways | etw.FlagsNamed)}
	r, _, _ = procTraceSet.Call(uintptr(h), 4, uintptr(unsafe.Pointer(&masks)), unsafe.Sizeof(masks))
	return win32(r)
}

// enableProvider has a provider write to the session.
func enableProvider(h uint64, g etw.GUID, p etw.Provider, stacks bool) error {
	params := struct {
		version, property, control uint32
		source                     etw.GUID
		_                          uint32
		filters                    uintptr
		count                      uint32
	}{version: 2}
	if stacks {
		params.property = 4 // EVENT_ENABLE_PROPERTY_STACK_TRACE
	}
	r, _, _ := procEnableTrace.Call(uintptr(h), uintptr(unsafe.Pointer(&g)), 1, uintptr(p.Level), uintptr(p.Keywords), 0, 0, uintptr(unsafe.Pointer(&params)))
	return win32(r)
}

// providers are those registered with Windows, by name.
func providers() (map[string]etw.GUID, error) {
	var b []uint64
	size := uint32(0)
	for range 10 {
		var at uintptr
		if len(b) > 0 {
			at = uintptr(unsafe.Pointer(&b[0]))
		}
		r, _, _ := procTdhProviders.Call(at, uintptr(unsafe.Pointer(&size)))
		if r == 0 {
			break
		}
		if windows.Errno(r) != errInsufficientSpace {
			return nil, fmt.Errorf("TdhEnumerateProviders: %w", windows.Errno(r))
		}
		size += 4096
		b = make([]uint64, size/8+1)
	}
	if len(b) == 0 {
		return nil, errors.New("no provider is registered")
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), len(b)*8)
	out := map[string]etw.GUID{}
	for i := range int(binary.LittleEndian.Uint32(raw)) {
		if 8+24*(i+1) > len(raw) {
			break
		}
		e := raw[8+24*i:]
		out[wideAt(raw, binary.LittleEndian.Uint32(e[20:]))] = etw.GUID(e[:16])
	}
	return out, nil
}

// findProvider is the GUID of a name, a GUID, or *name.
func findProvider(name string, all func() (map[string]etw.GUID, error)) (etw.GUID, error) {
	if g, ok := etw.ParseGUID(name); ok {
		return g, nil
	}
	if n, ok := strings.CutPrefix(name, "*"); ok {
		return etw.NameGUID(n), nil
	}
	m, err := all()
	if err != nil {
		return etw.GUID{}, err
	}
	var like []string
	for n, g := range m {
		if strings.EqualFold(n, name) {
			return g, nil
		}
		if strings.Contains(strings.ToLower(n), strings.ToLower(name)) {
			like = append(like, n)
		}
	}
	hint := "find_providers searches for names; a TraceLogging provider is *" + name
	if len(like) > 0 {
		sort.Strings(like)
		hint = "is it one of " + strings.Join(like[:min(len(like), 10)], ", ") + "?"
	}
	return etw.GUID{}, fmt.Errorf("no provider %q is registered; %s", name, hint)
}

func wideAt(b []byte, at uint32) string {
	if at == 0 {
		return ""
	}
	var u []uint16
	for i := int(at); i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return windows.UTF16ToString(u)
}

// eventRecord is EVENT_RECORD.
type eventRecord struct {
	size, headerType, flags, property uint16
	tid, pid                          uint32
	time                              int64
	provider                          etw.GUID
	id                                uint16
	version, channel, level, opcode   uint8
	task                              uint16
	keyword                           uint64
	times                             uint64
	activity                          etw.GUID
	cpu                               uint8
	align                             uint8
	logger                            uint16
	extendedCount, dataLen            uint16
	extended                          *extendedItem
	data                              *byte
	context                           uintptr
}

type extendedItem struct {
	_, typ, _, size uint16
	data            *byte
}

func (r *eventRecord) extra() []extendedItem {
	if r.extendedCount == 0 {
		return nil
	}
	return unsafe.Slice(r.extended, r.extendedCount)
}

// logfile is EVENT_TRACE_LOGFILEW.
type logfile struct {
	file, name *uint16
	_          int64
	_          uint32
	mode       uint32
	_          [88]byte
	header     [280]byte
	onBuffer   uintptr
	_          [2]uint32
	lost       uint32
	onEvent    uintptr
	kernel     uint32
	context    uintptr
}

// readTrace calls fn for every event of a file, in order of time, which is
// the performance counter's.
func readTrace(file string, begin func(freq int64) error, fn func(r *eventRecord)) error {
	f, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	// As they are, as records, on the performance counter's clock.
	l := &logfile{file: f, mode: 0x10000000 | 0x1000}
	var failed any
	l.onEvent = windows.NewCallback(func(r *eventRecord) uintptr {
		defer func() {
			if e := recover(); e != nil && failed == nil {
				failed = e
			}
		}()
		if failed == nil {
			fn(r)
		}
		return 0
	})
	h, _, err := procOpenTrace.Call(uintptr(unsafe.Pointer(l)))
	if h == ^uintptr(0) || h == 0xffffffff {
		return fmt.Errorf("OpenTrace: %w", err)
	}
	defer procCloseTrace.Call(h)
	if err := begin(int64(binary.LittleEndian.Uint64(l.header[256:]))); err != nil {
		return err
	}
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	if failed != nil {
		return fmt.Errorf("reading the trace: %v", failed)
	}
	if err := win32(r); err != nil {
		return fmt.Errorf("ProcessTrace: %w", err)
	}
	return nil
}

// describer names and formats providers' events by their manifests or, for
// TraceLogging, by what comes with them.
type describer struct {
	infos map[string][]byte
	maps  map[string][]byte
	names map[etw.GUID]string
}

func (d *describer) info(r *eventRecord) []byte {
	key := fmt.Sprintf("%x/%d/%d/%d", r.provider, r.id, r.version, r.opcode)
	for _, x := range r.extra() {
		if x.typ == 11 && x.size > 0 { // a TraceLogging schema
			h := fnv.New64a()
			h.Write(unsafe.Slice(x.data, x.size))
			key += fmt.Sprintf("/%x", h.Sum64())
		}
	}
	b, ok := d.infos[key]
	if !ok {
		b = tdhBuffer(func(at unsafe.Pointer, size *uint32) uintptr {
			e, _, _ := procTdhEventInfo.Call(uintptr(unsafe.Pointer(r)), 0, 0, uintptr(at), uintptr(unsafe.Pointer(size)))
			return e
		})
		d.infos[key] = b
	}
	return b
}

// tdhBuffer calls a function until the buffer is large enough.
func tdhBuffer(call func(at unsafe.Pointer, size *uint32) uintptr) []byte {
	size := uint32(4096)
	for range 5 {
		b := make([]uint64, size/8+1)
		size = uint32(len(b) * 8)
		switch e := call(unsafe.Pointer(&b[0]), &size); {
		case e == 0:
			return unsafe.Slice((*byte)(unsafe.Pointer(&b[0])), len(b)*8)
		case windows.Errno(e) != errInsufficientSpace:
			return nil
		}
	}
	return nil
}

func (d *describer) describe(r *eventRecord, text bool) (name, out string) {
	provider := d.names[r.provider]
	if provider == "" {
		provider = r.provider.String()
	}
	data := unsafe.Slice(r.data, r.dataLen)
	b := d.info(r)
	if b == nil {
		return fmt.Sprintf("%s/%d", provider, r.id), "no manifest; data " + hexCut(data)
	}
	u32 := func(at int) uint32 { return binary.LittleEndian.Uint32(b[at:]) }
	str := func(at int) string { return strings.TrimSpace(wideAt(b, u32(at))) }
	name = str(92)
	if u32(48) != 3 { // of a manifest: the name is an attribute few have
		if name = str(68); name == "" {
			name = fmt.Sprint(r.id)
			if msg := messageStart(str(76)); msg != "" {
				name += " (" + msg + ")"
			}
		}
		if op := str(72); op != "" && op != "Info" {
			name += "/" + op
		}
		if str(68) != "" {
			name += fmt.Sprintf("(%d)", r.id)
		}
	}
	name = provider + "/" + name
	if !text {
		return name, ""
	}
	if r.flags&0x4 != 0 { // EVENT_HEADER_FLAG_STRING_ONLY
		return name, wideAt(append([]byte{0, 0}, data...), 2)
	}
	f := &formatter{d: d, r: r, b: b, data: data, values: map[int]uint64{}, pointer: 8}
	if r.flags&0x20 != 0 {
		f.pointer = 4
	}
	if !f.properties(0, int(u32(104)), 0) {
		f.out = append(f.out, "... "+hexCut(f.data))
	}
	return name, strings.Join(f.out, " ")
}

// messageStart is a message up to its first parameter: what an event without
// a name is about.
func messageStart(s string) string {
	s, _, _ = strings.Cut(s, "%")
	s, _, _ = strings.Cut(s, "\n")
	if s = strings.TrimSpace(s); len(s) > 80 {
		s = s[:80] + "..."
	}
	return strings.ToValidUTF8(s, "")
}

func hexCut(b []byte) string {
	if len(b) > 64 {
		return fmt.Sprintf("%x... (%d bytes)", b[:64], len(b))
	}
	return fmt.Sprintf("%x", b)
}

type formatter struct {
	d       *describer
	r       *eventRecord
	b, data []byte
	values  map[int]uint64 // lengths and counts of later properties
	pointer int
	out     []string
}

func (f *formatter) properties(first, n, depth int) bool {
	le := binary.LittleEndian
	for i := first; i < first+n; i++ {
		at := 112 + 24*i
		if at+24 > len(f.b) || depth > 4 {
			return false
		}
		p := f.b[at:]
		flags, name := le.Uint32(p), wideAt(f.b, le.Uint32(p[4:]))
		count, length := int(le.Uint16(p[16:])), int(le.Uint16(p[18:]))
		if flags&4 != 0 {
			count = int(f.values[count])
		} else if count == 0 && flags&0x10 == 0 {
			count = 1
		}
		if flags&2 != 0 {
			length = int(f.values[length])
		}
		if flags&1 != 0 { // a structure
			for range count {
				f.out = append(f.out, name+"{")
				if !f.properties(int(le.Uint16(p[8:])), int(le.Uint16(p[10:])), depth+1) {
					return false
				}
				f.out = append(f.out, "}")
			}
			continue
		}
		in, outType := le.Uint16(p[8:]), le.Uint16(p[10:])
		if in == 14 && outType == 24 && length == 0 { // binary, an IPv6 address
			length = 16
		}
		var vals []string
		for range count {
			if in == 14 && length == 0 && flags&2 != 0 {
				vals = append(vals, "")
				continue
			}
			v, used, ok := f.value(in, outType, length, wideAt(f.b, le.Uint32(p[12:])))
			if !ok || used > len(f.data) {
				return false
			}
			if used > 0 && used <= 8 {
				var x [8]byte
				copy(x[:], f.data[:used])
				f.values[i] = le.Uint64(x[:])
			}
			f.data = f.data[used:]
			vals = append(vals, v)
		}
		v := strings.Join(vals, ",")
		if len(v) > 1024 {
			v = v[:1024] + "..."
		}
		f.out = append(f.out, name+"="+v)
	}
	return true
}

func (f *formatter) value(in, out uint16, length int, mapName string) (string, int, bool) {
	if len(f.data) == 0 {
		return "", 0, in == 1 || in == 2 // an empty string at the end
	}
	var m unsafe.Pointer
	if mapName != "" {
		key := f.r.provider.String() + mapName
		b, ok := f.d.maps[key]
		if !ok {
			n, _ := windows.UTF16PtrFromString(mapName)
			b = tdhBuffer(func(at unsafe.Pointer, size *uint32) uintptr {
				e, _, _ := procTdhMapInfo.Call(uintptr(unsafe.Pointer(f.r)), uintptr(unsafe.Pointer(n)), uintptr(at), uintptr(unsafe.Pointer(size)))
				return e
			})
			f.d.maps[key] = b
		}
		if b != nil {
			m = unsafe.Pointer(&b[0])
		}
	}
	buf := make([]uint16, 512)
	for range 4 {
		size, used := uint32(len(buf)*2), uint16(0)
		e, _, _ := procTdhFormat.Call(uintptr(unsafe.Pointer(&f.b[0])), uintptr(m), uintptr(f.pointer), uintptr(in), uintptr(out), uintptr(length),
			uintptr(len(f.data)), uintptr(unsafe.Pointer(&f.data[0])), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)))
		switch {
		case e == 0:
			return windows.UTF16ToString(buf), int(used), true
		case windows.Errno(e) == errInsufficientSpace:
			buf = make([]uint16, size/2+16)
		case m != nil: // a value that the map lacks
			m = nil
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}
