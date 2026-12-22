// Package memscan finds patterns in memory that arrives in pieces: bytes,
// text, pointers and regular expressions (mem_search). qfa-server uses it on
// a guest's physical memory, its guest helpers on a process's.
package memscan

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Pattern is one thing to look for: exactly one of the fields.
type Pattern struct {
	Hex     string `json:"hex,omitempty"`     // "48 8b ?? 05", ? is any nibble
	Text    string `json:"text,omitempty"`    // as UTF-8 and as UTF-16
	Pointer string `json:"pointer,omitempty"` // hex; aligned 64-bit values
	Regexp  string `json:"regexp,omitempty"`

	Span       uint64 `json:"span,omitempty"`        // Pointer: to anywhere in [Pointer, Pointer+Span)
	IgnoreCase bool   `json:"ignore_case,omitempty"` // Text, ASCII letters
}

// Spec is a whole search.
type Spec struct {
	Patterns []Pattern `json:"patterns"`
	Limit    int       `json:"limit"`   // hits listed per pattern; all are counted
	Context  int       `json:"context"` // bytes shown after the start of a hit
}

// Hit is one place where a pattern is.
type Hit struct {
	Pattern int    `json:"pattern"` // index
	Addr    uint64 `json:"addr"`
	Len     int    `json:"len"`
	As      string `json:"as,omitempty"`     // utf-16, when text was found so
	Region  string `json:"region,omitempty"` // of a process: what is mapped there
	At      uint64 `json:"at"`               // address of Bytes
	Bytes   []byte `json:"bytes"`
}

// Result is what a search found.
type Result struct {
	Hits    []Hit  `json:"hits"`
	Counts  []int  `json:"counts"` // per pattern
	Scanned uint64 `json:"scanned"`

	// Of a process.
	PID  int    `json:"pid,omitempty"`
	Name string `json:"name,omitempty"`
}

const (
	maxPatterns = 32
	maxLen      = 1024 // bytes of a pattern, and of a regexp's match across pieces
	before      = 16   // bytes shown before a hit
)

type matcher struct {
	pattern int
	as      string

	val, mask []byte // val is masked already
	lit       int    // val[lit:lit+litLen] has a full mask: searched for first
	litLen    int

	lo, hi uint64 // pointer range, hi inclusive
	ptr    bool

	re      *regexp.Regexp
	reAfter uint64 // the last match of re ended here
}

// Scanner searches memory given to Feed in ascending order.
type Scanner struct {
	Result
	Region string // given to the hits

	spec Spec
	ms   []matcher
	win  []byte // the end of the last piece
	at   uint64 // its address
	next uint64 // where the last piece ended
	keep int

	scanned int // win[:scanned] was searched for matches that start there
}

// New checks spec's patterns.
func New(spec Spec) (*Scanner, error) {
	if len(spec.Patterns) == 0 || len(spec.Patterns) > maxPatterns {
		return nil, fmt.Errorf("give 1 to %d patterns", maxPatterns)
	}
	s := &Scanner{spec: spec, keep: 8}
	s.Counts = make([]int, len(spec.Patterns))
	s.Hits = []Hit{}
	for i, p := range spec.Patterns {
		ms, err := p.compile()
		if err != nil {
			return nil, fmt.Errorf("pattern %d: %w", i, err)
		}
		for _, m := range ms {
			m.pattern = i
			if m.re != nil {
				s.keep = maxLen
			}
			s.keep = max(s.keep, len(m.val))
			s.ms = append(s.ms, m)
		}
	}
	return s, nil
}

func (p Pattern) compile() ([]matcher, error) {
	n := 0
	for _, f := range []string{p.Hex, p.Text, p.Pointer, p.Regexp} {
		if f != "" {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("give one of hex, text, pointer and regexp")
	}
	if p.Span != 0 && p.Pointer == "" || p.IgnoreCase && p.Text == "" {
		return nil, errors.New("span goes with pointer, ignore_case with text (a regexp takes (?i))")
	}
	switch {
	case p.Hex != "":
		val, mask, err := parseHex(p.Hex)
		if err != nil {
			return nil, err
		}
		return literal("", val, mask)
	case p.Text != "":
		u8 := []byte(p.Text)
		var u16 []byte
		for _, u := range utf16.Encode([]rune(p.Text)) {
			u16 = binary.LittleEndian.AppendUint16(u16, u)
		}
		fold := func(b []byte) []byte {
			mask := bytes.Repeat([]byte{0xff}, len(b))
			for i, c := range b {
				wide := len(b) == len(u16) && len(u16) != len(u8)
				letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
				if p.IgnoreCase && letter && (!wide || i%2 == 0 && b[i+1] == 0) {
					mask[i] = 0xdf
				}
			}
			return mask
		}
		a, err := literal("", u8, fold(u8))
		if err != nil {
			return nil, err
		}
		b, err := literal("utf-16", u16, fold(u16))
		return append(a, b...), err
	case p.Pointer != "":
		lo, err := strconv.ParseUint(strings.TrimPrefix(strings.ReplaceAll(strings.ToLower(p.Pointer), "`", ""), "0x"), 16, 64)
		if err != nil {
			return nil, fmt.Errorf("not a hex number: %q", p.Pointer)
		}
		hi := lo + max(p.Span, 1) - 1
		if hi < lo {
			return nil, errors.New("span goes past the end of the address space")
		}
		return []matcher{{ptr: true, lo: lo, hi: hi}}, nil
	}
	re, err := regexp.Compile(p.Regexp)
	if err != nil {
		return nil, err
	}
	if re.Match(nil) {
		return nil, errors.New("the regexp matches nothing at all, that is, everywhere")
	}
	return []matcher{{re: re}}, nil
}

func parseHex(s string) (val, mask []byte, err error) {
	s = strings.Join(strings.Fields(s), "")
	if len(s)%2 != 0 {
		return nil, nil, errors.New("hex: an odd number of digits (?? is any byte)")
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '?' && !strings.ContainsRune("0123456789abcdefABCDEF", rune(s[i])) {
			return nil, nil, fmt.Errorf("hex: %q is no hex digit", s[i])
		}
	}
	val, _ = hex.DecodeString(strings.ReplaceAll(s, "?", "0"))
	mask = make([]byte, len(val))
	for i := range mask {
		if s[2*i] != '?' {
			mask[i] |= 0xf0
		}
		if s[2*i+1] != '?' {
			mask[i] |= 0x0f
		}
	}
	return val, mask, nil
}

func literal(as string, val, mask []byte) ([]matcher, error) {
	if len(val) > maxLen {
		return nil, fmt.Errorf("longer than %d bytes", maxLen)
	}
	m := matcher{as: as, val: make([]byte, len(val)), mask: mask}
	fixed := false
	for i := range val {
		m.val[i] = val[i] & mask[i]
		fixed = fixed || mask[i] != 0
	}
	if !fixed {
		return nil, errors.New("it matches anything")
	}
	for i := 0; i < len(mask); i++ {
		j := i
		for j < len(mask) && mask[j] == 0xff {
			j++
		}
		if j-i > m.litLen {
			m.lit, m.litLen = i, j-i
		}
		i = j
	}
	return []matcher{m}, nil
}

func (m *matcher) at(b []byte) bool {
	for i, v := range m.val {
		if b[i]&m.mask[i] != v {
			return false
		}
	}
	return true
}

// Feed searches the memory at addr. A piece that starts where the last one
// ended goes on from it: matches may span the two.
func (s *Scanner) Feed(addr uint64, b []byte) {
	if len(s.win) > 0 && addr != s.next {
		s.Flush()
	}
	if len(s.win) == 0 {
		s.at = addr
	}
	s.Scanned += uint64(len(b))
	s.win = append(s.win, b...)
	s.next = addr + uint64(len(b))
	if end := len(s.win) - s.keep; end > 0 {
		s.scan(end)
		// What precedes the next piece's first hits stays, to be shown.
		cut := max(end-before, 0)
		s.win = append(s.win[:0], s.win[cut:]...)
		s.at += uint64(cut)
		s.scanned = end - cut
	}
}

// Flush searches what is left: no more memory follows on the last piece.
func (s *Scanner) Flush() {
	s.scan(len(s.win))
	s.win = s.win[:0]
	s.scanned = 0
}

// scan reports the matches that start before win[end].
func (s *Scanner) scan(end int) {
	w, from := s.win, s.scanned
	for i := range s.ms {
		m := &s.ms[i]
		switch {
		case m.ptr:
			p := from + int(-(s.at+uint64(from))&7)
			for ; p < end && p+8 <= len(w); p += 8 {
				if v := binary.LittleEndian.Uint64(w[p:]); v >= m.lo && v <= m.hi {
					s.hit(m, p, 8)
				}
			}
		case m.re != nil:
			p := from
			if m.reAfter > s.at+uint64(p) && m.reAfter <= s.at+uint64(len(w)) {
				p = int(m.reAfter - s.at)
			}
			for p < end {
				loc := m.re.FindIndex(w[p:])
				if loc == nil || p+loc[0] >= end {
					break
				}
				s.hit(m, p+loc[0], loc[1]-loc[0])
				p += max(loc[1], loc[0]+1)
				m.reAfter = s.at + uint64(p)
			}
		case m.litLen > 0:
			lit := m.val[m.lit : m.lit+m.litLen]
			for p := from; p < end && p+len(m.val) <= len(w); p++ {
				// p+lit is where the fixed part of a match at p is.
				i := bytes.Index(w[p+m.lit:min(end-1+m.lit+m.litLen, len(w))], lit)
				if i < 0 {
					break
				}
				p += i
				if p+len(m.val) <= len(w) && m.at(w[p:]) {
					s.hit(m, p, len(m.val))
				}
			}
		default:
			for p := from; p < end && p+len(m.val) <= len(w); p++ {
				if w[p]&m.mask[0] == m.val[0] && m.at(w[p:]) {
					s.hit(m, p, len(m.val))
				}
			}
		}
	}
}

func (s *Scanner) hit(m *matcher, p, n int) {
	s.Counts[m.pattern]++
	if s.Counts[m.pattern] > s.spec.Limit {
		return
	}
	lo := max(p-before, 0)
	s.Hits = append(s.Hits, Hit{Pattern: m.pattern, Addr: s.at + uint64(p), Len: n, As: m.as, Region: s.Region,
		At: s.at + uint64(lo), Bytes: bytes.Clone(s.win[lo:min(p+s.spec.Context, len(s.win))])})
}
