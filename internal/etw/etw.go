// Package etw is win_trace's part that needs no Windows: what qfa-server and
// its guest helper tell each other, and how a trace's events become a
// summary. The helper reads the events themselves (cmd/qfa-winhelper).
package etw

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"qfa/internal/procstack"
)

// GUID is as in memory.
type GUID [16]byte

func (g GUID) String() string {
	le := binary.LittleEndian
	return fmt.Sprintf("{%08x-%04x-%04x-%x-%x}", le.Uint32(g[:]), le.Uint16(g[4:]), le.Uint16(g[6:]), g[8:10], g[10:])
}

var guidRe = regexp.MustCompile(`^\{?([0-9A-Fa-f]{8})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{4})-([0-9A-Fa-f]{12})\}?$`)

// ParseGUID reads one, with or without braces.
func ParseGUID(s string) (g GUID, ok bool) {
	mm := guidRe.FindStringSubmatch(s)
	if mm == nil {
		return g, false
	}
	n := func(s string) uint64 { v, _ := strconv.ParseUint(s, 16, 64); return v }
	binary.LittleEndian.PutUint32(g[:], uint32(n(mm[1])))
	binary.LittleEndian.PutUint16(g[4:], uint16(n(mm[2])))
	binary.LittleEndian.PutUint16(g[6:], uint16(n(mm[3])))
	binary.BigEndian.PutUint64(g[8:], n(mm[4])<<48|n(mm[5]))
	return g, true
}

func mustGUID(s string) GUID {
	g, ok := ParseGUID(s)
	if !ok {
		panic(s)
	}
	return g
}

// NameGUID is the GUID that TraceLogging and .NET make of a provider's name.
func NameGUID(name string) GUID {
	h := sha1.New()
	h.Write([]byte{0x48, 0x2c, 0x2d, 0xb2, 0xc3, 0x90, 0x47, 0xc8, 0x87, 0xf8, 0x1a, 0x15, 0xbf, 0xc1, 0x30, 0xfb})
	for _, c := range utf16.Encode([]rune(strings.ToUpper(name))) {
		h.Write([]byte{byte(c >> 8), byte(c)})
	}
	g := GUID(h.Sum(nil)[:16])
	g[7] = g[7]&0x0f | 0x50
	return g
}

// Provider is an event provider to listen to.
type Provider struct {
	Name     string // or a GUID, or *Name to hash the name
	Level    uint8
	Keywords uint64
}

// ParseProvider reads NAME[:LEVEL[:KEYWORDS]].
func ParseProvider(s string) (Provider, error) {
	l := strings.Split(s, ":")
	p := Provider{Name: strings.TrimSpace(l[0]), Level: 5, Keywords: ^uint64(0)}
	if p.Name == "" || p.Name == "*" || len(l) > 3 || strings.ContainsAny(s, "\r\n\x00") {
		return p, fmt.Errorf("provider %q: want NAME[:LEVEL[:KEYWORDS]], NAME being a name, a {GUID}, or *NAME for a TraceLogging provider", s)
	}
	if len(l) > 1 && l[1] != "" {
		v, err := strconv.ParseUint(l[1], 0, 8)
		if err != nil {
			return p, fmt.Errorf("provider %q: the level is 1 (critical) to 5 (verbose), or up to 255", s)
		}
		p.Level = uint8(v)
	}
	if len(l) > 2 {
		v, err := strconv.ParseUint(l[2], 0, 64)
		if err != nil {
			return p, fmt.Errorf("provider %q: keywords are a number, such as 0x10", s)
		}
		p.Keywords = v
	}
	return p, nil
}

// Group is a set of kernel events one can ask for.
type Group struct {
	Name    string
	Flags   uint32         // EVENT_TRACE_FLAG_*
	Mask    [2]uint32      // an index into the group masks and the bits there
	Threads bool           // its events do not say which thread they are of
	Stacks  []ClassicEvent // what can have a stack
}

// ClassicEvent is CLASSIC_EVENT_ID.
type ClassicEvent struct {
	GUID GUID
	Type uint8
	_    [7]uint8
}

// The kernel's event classes.
var (
	guidProcess  = mustGUID("3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c")
	guidThread   = mustGUID("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c")
	guidFault    = mustGUID("3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c")
	guidDisk     = mustGUID("3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c")
	guidImage    = mustGUID("2cb15d1d-5fc1-11d2-abe1-00a0c911f518")
	guidFile     = mustGUID("90cbdc39-4a3e-11d1-84f4-0000f80464e3")
	guidRegistry = mustGUID("ae53722e-c863-11d2-8659-00c04fa321a1")
	guidTCP      = mustGUID("9a280ac0-c8e0-11d1-84e2-00c04fb998a2")
	guidUDP      = mustGUID("bf3a50c5-a9c9-4988-a005-2df0b7c80f80")
	guidPerf     = mustGUID("ce1dbfb4-137e-4da6-87b0-3f59aa102cbc")
	guidPool     = mustGUID("0268a8b6-74fd-4302-9dd0-6e8f1795c0cf")
	guidObject   = mustGUID("89497f50-effe-4440-8cf2-ce6b1cdcaca7")
	guidStack    = mustGUID("def2fe46-7bd6-4b80-bd94-f57fe20d0ce3")
	kernelGUIDs  = []GUID{guidProcess, guidThread, guidFault, guidDisk, guidImage, guidFile, guidRegistry, guidTCP, guidUDP, guidPerf, guidPool, guidObject, guidStack}
)

func classic(g GUID, types ...uint8) (out []ClassicEvent) {
	for _, t := range types {
		out = append(out, ClassicEvent{GUID: g, Type: t})
	}
	return out
}

const (
	flagProcess, flagThread, flagImage, flagSwitch = 0x1, 0x2, 0x4, 0x10
	// FlagsAlways are for knowing whose an event is and where its stack is.
	// The last one is EVENT_TRACE_FLAG_NO_SYSCONFIG: without it the end of a
	// trace describes every device, and waits for minutes while Windows
	// installs something.
	FlagsAlways = flagProcess | flagThread | flagImage | 0x10000000
	// FlagsNamed are those whose files and keys get names at the end.
	FlagsNamed = 0x200 | 0x20000
)

// Groups are the kernel events there are.
var Groups = []Group{
	{Name: "process", Stacks: classic(guidProcess, 1)},
	{Name: "thread", Stacks: classic(guidThread, 1)},
	{Name: "image", Stacks: classic(guidImage, 10)},
	{Name: "syscall", Flags: 0x80, Threads: true, Stacks: classic(guidPerf, 51)},
	{Name: "file", Flags: 0x200 | 0x2000000 | 0x4000000, Stacks: classic(guidFile, 64, 67, 68, 69, 70, 71, 72, 73, 74, 75, 77)},
	{Name: "registry", Flags: 0x20000, Stacks: classic(guidRegistry, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21)},
	{Name: "network", Flags: 0x10000},
	{Name: "disk", Flags: 0x100 | 0x200},
	{Name: "memory", Flags: 0x4000 | 0x2000, Stacks: classic(guidFault, 98, 99)},
	{Name: "dpc", Flags: 0x20 | 0x40},
	{Name: "profile", Flags: 0x1000000, Stacks: classic(guidPerf, 46)},
	{Name: "pool", Mask: [2]uint32{1, 0x40}, Threads: true, Stacks: classic(guidPool, 32, 33, 34, 35)},
	{Name: "handle", Mask: [2]uint32{4, 0x40}, Threads: true, Stacks: classic(guidObject, 32, 33, 34)},
}

// DefaultGroups is what a program does, in short.
var DefaultGroups = []string{"process", "image", "file", "registry", "network"}

// FindGroup is a group by name.
func FindGroup(name string) (Group, error) {
	var names []string
	for _, g := range Groups {
		if g.Name == name {
			return g, nil
		}
		names = append(names, g.Name)
	}
	return Group{}, fmt.Errorf("no kernel events %q: there are %s", name, strings.Join(names, ", "))
}

// RunSpec has the helper record a trace.
type RunSpec struct {
	File      string     `json:"file"` // the .etl; what the report needs to know goes to FILE.json
	Shell     string     `json:"shell,omitempty"`
	Seconds   int        `json:"seconds,omitempty"` // without a command
	Kernel    []string   `json:"kernel,omitempty"`
	Providers []Provider `json:"providers,omitempty"`
	Stacks    bool       `json:"stacks,omitempty"`
	TimeoutS  int        `json:"timeout_s"`
	MaxMB     int        `json:"max_mb"`
}

// Run is how it went.
type Run struct {
	PID      uint32   `json:"pid,omitempty"`
	Kernel   []string `json:"kernel,omitempty"`
	ExitCode *int     `json:"exit_code,omitempty"`
	TimedOut bool     `json:"timed_out,omitempty"`
	Stdout   string   `json:"stdout,omitempty"`
	Stderr   string   `json:"stderr,omitempty"`
	Lost     uint32   `json:"lost,omitempty"`
	Bytes    int64    `json:"bytes"`
	Full     bool     `json:"full,omitempty"`
	Notes    []string `json:"notes,omitempty"`
	// Modules have the system calls, for naming them.
	Modules []procstack.Module `json:"modules,omitempty"`
}

// ReportSpec has the helper read a trace.
type ReportSpec struct {
	File     string            `json:"file"`
	All      bool              `json:"all,omitempty"`   // every process, not only the command's
	PIDs     []uint32          `json:"pids,omitempty"`  // these, too
	Names    []string          `json:"names,omitempty"` // and those
	Match    string            `json:"match,omitempty"`
	Failed   bool              `json:"failed,omitempty"`
	Skip     int               `json:"skip,omitempty"`
	MaxBytes int               `json:"max_bytes"`
	Top      int               `json:"top"`
	Syscalls map[string]string `json:"syscalls,omitempty"` // hexadecimal address: name
}

// Row sums up events of one name, or of one name and routine.
type Row struct {
	Name    string           `json:"name"`
	Frame   *procstack.Frame `json:"frame,omitempty"` // the routine
	Count   int64            `json:"count"`
	Failed  int64            `json:"failed,omitempty"`
	TotalUS float64          `json:"total_us,omitempty"`
	MaxUS   float64          `json:"max_us,omitempty"`
	Bytes   int64            `json:"bytes,omitempty"`
}

// Stack is where events of one name came from.
type Stack struct {
	Name    string            `json:"name"`
	Count   int64             `json:"count"`
	TotalUS float64           `json:"total_us,omitempty"`
	Frames  []procstack.Frame `json:"frames"`
}

// Line is one event.
type Line struct {
	Text  string           `json:"text"`
	Frame *procstack.Frame `json:"frame,omitempty"`
}

// Outside is a process whose events were left out.
type Outside struct {
	Process string `json:"process"`
	Count   int64  `json:"count"`
}

// Report is what the helper found. The PCs of its frames lie in Modules,
// which are laid out side by side: they are not guest addresses.
type Report struct {
	Events  int64              `json:"events"`
	Rows    []Row              `json:"rows"`
	Other   int                `json:"other,omitempty"` // rows left out
	Lines   []Line             `json:"lines"`
	Matched int64              `json:"matched"` // events the lines are of; the rest was over max_bytes
	Outside []Outside          `json:"outside,omitempty"`
	Stacks  []Stack            `json:"stacks,omitempty"`
	Modules []procstack.Module `json:"modules,omitempty"`
	Pool    []PoolTag          `json:"pool,omitempty"`
	Notes   []string           `json:"notes,omitempty"`
	Run     Run                `json:"run"`
}

// PoolTag is what was allocated under a tag and not freed before the trace
// ended.
type PoolTag struct {
	Tag    string `json:"tag"`
	Allocs int64  `json:"allocs"`
	Left   int64  `json:"left"`
	Bytes  int64  `json:"left_bytes"`
}

var statusNames = map[uint32]string{
	0x00000102: "TIMEOUT", 0x00000103: "PENDING", 0x00000104: "REPARSE", 0x80000005: "BUFFER_OVERFLOW", 0x80000006: "NO_MORE_FILES", 0x8000001a: "NO_MORE_ENTRIES",
	0xc0000001: "UNSUCCESSFUL", 0xc0000002: "NOT_IMPLEMENTED", 0xc0000003: "INVALID_INFO_CLASS", 0xc0000004: "INFO_LENGTH_MISMATCH", 0xc0000005: "ACCESS_VIOLATION",
	0xc0000008: "INVALID_HANDLE", 0xc000000d: "INVALID_PARAMETER", 0xc000000e: "NO_SUCH_DEVICE", 0xc000000f: "NO_SUCH_FILE", 0xc0000010: "INVALID_DEVICE_REQUEST", 0xc0000011: "END_OF_FILE",
	0xc0000017: "NO_MEMORY", 0xc0000018: "CONFLICTING_ADDRESSES", 0xc0000022: "ACCESS_DENIED", 0xc0000023: "BUFFER_TOO_SMALL", 0xc0000024: "OBJECT_TYPE_MISMATCH", 0xc0000034: "OBJECT_NAME_NOT_FOUND",
	0xc0000035: "OBJECT_NAME_COLLISION", 0xc000003a: "OBJECT_PATH_NOT_FOUND", 0xc0000043: "SHARING_VIOLATION", 0xc0000054: "FILE_LOCK_CONFLICT", 0xc0000056: "DELETE_PENDING", 0xc0000061: "PRIVILEGE_NOT_HELD", 0xc000007c: "NO_TOKEN",
	0xc000009a: "INSUFFICIENT_RESOURCES", 0xc00000a3: "DEVICE_NOT_READY", 0xc00000b5: "IO_TIMEOUT", 0xc00000ba: "FILE_IS_A_DIRECTORY", 0xc00000bb: "NOT_SUPPORTED", 0xc0000101: "DIRECTORY_NOT_EMPTY", 0xc0000103: "NOT_A_DIRECTORY",
	0xc0000120: "CANCELLED", 0xc0000135: "DLL_NOT_FOUND", 0xc0000184: "INVALID_DEVICE_STATE", 0xc0000206: "INVALID_BUFFER_SIZE", 0xc0000225: "NOT_FOUND", 0xc0000275: "NOT_A_REPARSE_POINT", 0xc0000428: "INVALID_IMAGE_HASH",
}

func statusText(s uint32) string {
	if n := statusNames[s]; n != "" {
		return n
	}
	return fmt.Sprintf("0x%08x", s)
}

// SyscallNames picks the system calls out of an image's symbols.
func SyscallNames(name string) bool {
	return len(name) > 2 && name[:2] == "Nt" && name[2] >= 'A' && name[2] <= 'Z'
}

func isKernel(g GUID) bool { return slices.Contains(kernelGUIDs, g) }
