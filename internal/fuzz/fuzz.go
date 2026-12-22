// Package fuzz is what qfa-server and its guest helper share for fuzz_run:
// the memory they talk through, the inputs' format and how inputs mutate.
package fuzz

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
)

// The helper keeps its progress, the input being run and the inputs that
// reached new code in locked memory, which qfa reads from outside the
// guest: it is still there when the kernel has crashed.
const (
	Magic     = 0x7a7a75666166712d // "-qfafuzz"
	PageSize  = 4096
	InputOff  = PageSize
	MaxInput  = 64 << 10
	LogOff    = InputOff + MaxInput
	LogSize   = 1 << 20
	SharedLen = LogOff + LogSize
)

// Words of the shared memory's first page.
const (
	HMagic = iota
	HState // Running, Done
	HExecs
	HEdges
	HCorpus
	HTimeouts
	HInputLen // of the input being run, at InputOff
	HLogLen   // bytes of records (AppendRecord) at LogOff
	HWords
)

// States.
const (
	Running = 1 + iota
	Done
)

// Config is what the helper is told.
type Config struct {
	Command   []string `json:"command,omitempty"` // @@: the input's file; without one, it is on stdin
	Device    string   `json:"device,omitempty"`
	Ioctls    []uint32 `json:"ioctls,omitempty"`
	Cover     string   `json:"cover,omitempty"` // file: the code to count (qfa-linhelper cover)
	Dict      [][]byte `json:"dict,omitempty"`
	TimeoutMS int      `json:"timeout_ms"`
	Seconds   int      `json:"seconds"`
	MaxLen    int      `json:"max_len"`
	Seed      uint64   `json:"seed"`
	Replay    bool     `json:"replay,omitempty"` // only run the corpus
	Warnings  bool     `json:"warnings"`         // a kernel WARNING is a crash
}

// Ready is what the helper says once it runs.
type Ready struct {
	Pages []uint64 `json:"pages"` // physical addresses of the shared memory
	KCOV  bool     `json:"kcov"`
	Why   string   `json:"why,omitempty"` // no KCOV
}

// AppendRecord adds an input to a list of them.
func AppendRecord(b, in []byte) []byte {
	return append(binary.LittleEndian.AppendUint32(b, uint32(len(in))), in...)
}

// Records splits a list of inputs; an incomplete last one is an error.
func Records(b []byte) (list [][]byte, err error) {
	for len(b) > 0 {
		if len(b) < 4 {
			return list, errors.New("truncated corpus")
		}
		n := binary.LittleEndian.Uint32(b)
		if n > MaxInput || int(n) > len(b)-4 {
			return list, errors.New("damaged corpus")
		}
		list = append(list, slices.Clone(b[4:4+n]))
		b = b[4+n:]
	}
	return list, nil
}

// Op is one call on a fuzzed device. An input for a device is a list of
// them: a byte that picks the call (its top bit: an ioctl's argument is a
// number, not a buffer), the data's length in two bytes, the data.
type Op struct {
	Call   byte // below the number of ioctls: that one; then write, read
	Scalar bool
	Data   []byte
}

const (
	maxOps    = 64
	maxOpData = 4096
)

// ParseOps reads an input; any bytes make sense. ioctls: how many there are.
func ParseOps(in []byte, ioctls int) []Op {
	var ops []Op
	for len(in) >= 3 && len(ops) < maxOps {
		n := min(int(binary.LittleEndian.Uint16(in[1:]))%(maxOpData+1), len(in)-3)
		ops = append(ops, Op{Call: (in[0] & 0x7f) % byte(ioctls+2), Scalar: in[0]&0x80 != 0, Data: in[3 : 3+n]})
		in = in[3+n:]
	}
	return ops
}

// EncodeOps is ParseOps' reverse.
func EncodeOps(ops []Op) []byte {
	var b []byte
	for _, o := range ops[:min(len(ops), maxOps)] {
		c := o.Call
		if o.Scalar {
			c |= 0x80
		}
		d := o.Data[:min(len(o.Data), maxOpData)]
		b = append(binary.LittleEndian.AppendUint16(append(b, c), uint16(len(d))), d...)
	}
	return b
}

// Arg is a scalar ioctl's argument. 32 bits: never an address the helper's
// own memory is at.
func (o Op) Arg() uint32 {
	var b [4]byte
	copy(b[:], o.Data)
	return binary.LittleEndian.Uint32(b[:])
}

// Describe spells a device's input out.
func Describe(in []byte, ioctls []uint32) []string {
	var out []string
	for _, o := range ParseOps(in, len(ioctls)) {
		d := hex.EncodeToString(o.Data)
		if len(d) > 512 {
			d = d[:512] + fmt.Sprintf("... (%d bytes)", len(o.Data))
		}
		switch i := int(o.Call); {
		case i < len(ioctls) && o.Scalar:
			out = append(out, fmt.Sprintf("ioctl(0x%x, 0x%x)", ioctls[i], o.Arg()))
		case i < len(ioctls):
			out = append(out, fmt.Sprintf("ioctl(0x%x, {%s})", ioctls[i], d))
		case i == len(ioctls):
			out = append(out, "write("+d+")")
		default:
			out = append(out, fmt.Sprintf("read(%d)", len(o.Data)))
		}
	}
	return out
}

// Mutator makes new inputs out of old ones.
type Mutator struct {
	R      *rand.Rand
	Dict   [][]byte
	MaxLen int
	Ioctls int // -1: the input is not for a device

	learned [][]byte
}

var interesting = []uint64{0, 1, 2, 4, 8, 16, 31, 32, 63, 64, 100, 127, 128, 255, 256, 511, 512, 1000, 1024, 4095, 4096, 4097,
	32767, 32768, 65535, 65536, 1<<31 - 1, 1 << 31, 1<<32 - 1, 1 << 32, 1<<63 - 1, 1 << 63, ^uint64(0), ^uint64(0) - 1}

// Mutate returns a changed copy of in; other is another input to mix with.
func (m *Mutator) Mutate(in, other []byte) []byte {
	if m.Ioctls < 0 {
		out := m.bytes(slices.Clone(in), other, m.MaxLen)
		return out
	}
	ops := slices.Clone(ParseOps(in, m.Ioctls))
	more := ParseOps(other, m.Ioctls)
	for range 1 + m.R.IntN(3) {
		switch i, k := m.R.IntN(max(len(ops), 1)), m.R.IntN(10); {
		case len(ops) == 0 || k == 0 && len(ops) < maxOps: // a new call
			ops = slices.Insert(ops, m.R.IntN(len(ops)+1), Op{Call: byte(m.R.IntN(m.Ioctls + 2)), Scalar: m.R.IntN(4) == 0, Data: make([]byte, m.R.IntN(65))})
		case k == 1 && len(ops) > 1:
			ops = slices.Delete(ops, i, i+1)
		case k == 2 && len(ops) < maxOps:
			ops = slices.Insert(ops, i, ops[i])
		case k == 3 && len(more) > 0 && len(ops) < maxOps:
			ops = slices.Insert(ops, i, more[m.R.IntN(len(more))])
		case k == 4:
			ops[i].Call = byte(m.R.IntN(m.Ioctls + 2))
		case k == 5:
			ops[i].Scalar = !ops[i].Scalar
		default:
			var o []byte
			if len(more) > 0 {
				o = more[m.R.IntN(len(more))].Data
			}
			ops[i].Data = m.bytes(slices.Clone(ops[i].Data), o, min(m.MaxLen, maxOpData))
		}
	}
	out := EncodeOps(ops)
	for len(out) > m.MaxLen && len(ops) > 1 {
		ops = ops[:len(ops)-1]
		out = EncodeOps(ops)
	}
	return out[:min(len(out), m.MaxLen)]
}

func (m *Mutator) bytes(b, other []byte, maxLen int) []byte {
	for range 1 << m.R.IntN(5) {
		n := len(b)
		k := m.R.IntN(10)
		if n == 0 {
			k = 7
		}
		at := m.R.IntN(n + 1)
		p := min(at, max(n-1, 0))
		switch k {
		case 0, 1:
			b[p] ^= 1 << m.R.IntN(8)
		case 2:
			b[p] = byte(m.R.Uint32())
		case 3, 4: // a number: an interesting one, or a little more or less
			w := 1 << m.R.IntN(4)
			if p+w > n {
				continue
			}
			var v [8]byte
			copy(v[:], b[p:p+w])
			x := binary.LittleEndian.Uint64(v[:]) + uint64(m.R.IntN(71)) - 35
			if k == 3 {
				x = interesting[m.R.IntN(len(interesting))]
			}
			binary.LittleEndian.PutUint64(v[:], x)
			copy(b[p:p+w], v[:w])
		case 5: // delete
			b = slices.Delete(b, p, min(n, p+1+m.R.IntN(16)))
		case 6: // repeat
			b = slices.Insert(b, at, slices.Clone(b[p:min(n, p+1+m.R.IntN(32))])...)
		case 7: // insert
			ins := make([]byte, 1+m.R.IntN(16))
			for i := range ins {
				ins[i] = byte(m.R.Uint32())
			}
			b = slices.Insert(b, at, ins...)
		case 8:
			if len(m.Dict)+len(m.learned) > 0 {
				d := m.word()
				if m.R.IntN(2) == 0 {
					b = slices.Insert(b, at, d...)
				} else {
					b = append(b[:p], append(slices.Clone(d), b[min(n, p+len(d)):]...)...)
				}
			}
		case 9: // the other's end
			if len(other) > 0 {
				b = append(b[:at], other[m.R.IntN(len(other)):]...)
			}
		}
		if len(b) > maxLen {
			b = b[:maxLen]
		}
	}
	return b
}

// Cmp is a comparison the kernel made while an input ran.
type Cmp struct {
	Size  int // bytes
	Const bool
	A, B  uint64 // Const: A is the constant
}

// Hints returns up to limit copies of in with bytes a comparison looked at
// (the variable side, found in the input) replaced by what they were
// compared with: this gets through checks for magic numbers. A value such
// as 0 is in many places, of which only some matter: which ones are tried is
// left to chance, and the constants stay in the dictionary for more tries.
func (m *Mutator) Hints(in []byte, cmps []Cmp, limit int) [][]byte {
	type change struct {
		at, size int
		want     uint64
	}
	var all []change
	known := map[Cmp]bool{}
	try := func(size int, have, want uint64) {
		var h, w [8]byte
		binary.LittleEndian.PutUint64(h[:], have)
		binary.LittleEndian.PutUint64(w[:], want)
		k := Cmp{Size: size, A: binary.LittleEndian.Uint64(h[:]), B: want}
		if string(h[:size]) == string(w[:size]) || known[k] {
			return
		}
		known[k] = true
		for at := 0; at+size <= len(in) && len(all) < 1<<18; at++ {
			if string(in[at:at+size]) == string(h[:size]) {
				all = append(all, change{at, size, want})
			}
		}
	}
	for _, c := range cmps {
		if c.Size < 1 || c.Size > 8 {
			continue
		}
		try(c.Size, c.B, c.A)
		if c.Const {
			m.learn(c.A, c.Size)
		} else {
			try(c.Size, c.A, c.B)
		}
	}
	m.R.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	var out [][]byte
	for _, x := range all[:min(len(all), limit)] {
		c := slices.Clone(in)
		var w [8]byte
		binary.LittleEndian.PutUint64(w[:], x.want)
		copy(c[x.at:], w[:x.size])
		out = append(out, c)
	}
	return out
}

const maxLearned = 512

// learn adds a constant the kernel compared with to the dictionary.
func (m *Mutator) learn(v uint64, size int) {
	w := binary.LittleEndian.AppendUint64(nil, v)[:size]
	if slices.ContainsFunc(m.learned, func(x []byte) bool { return string(x) == string(w) }) {
		return
	}
	if len(m.learned) < maxLearned {
		m.learned = append(m.learned, w)
	} else {
		m.learned[m.R.IntN(maxLearned)] = w
	}
}

// word is one of the dictionary's.
func (m *Mutator) word() []byte {
	if n := m.R.IntN(len(m.Dict) + len(m.learned)); n < len(m.Dict) {
		return m.Dict[n]
	} else {
		return m.learned[n-len(m.Dict)]
	}
}
