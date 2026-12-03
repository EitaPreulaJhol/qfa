// Package gdbmi drives gdb through its machine interface (MI3).
package gdbmi

import (
	"fmt"
	"strconv"
	"strings"
)

// Record is one parsed MI output line.
type Record struct {
	Token int    // -1 when absent
	Kind  byte   // '^' result, '*' exec async, '+' status async, '=' notify async, '~' console, '@' target, '&' log
	Class string // done, running, error, stopped, ...; empty for stream records
	Data  map[string]any
	Text  string // stream records: unescaped text
}

// Parse parses one line of MI output. It returns ok=false for the
// "(gdb)" prompt and unparseable lines.
func Parse(line string) (Record, bool) {
	line = strings.TrimRight(line, "\r\n")
	r := Record{Token: -1}
	if line == "" || strings.HasPrefix(line, "(gdb)") {
		return r, false
	}
	i := 0
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	if i > 0 {
		r.Token, _ = strconv.Atoi(line[:i])
	}
	if i >= len(line) {
		return r, false
	}
	r.Kind = line[i]
	rest := line[i+1:]
	switch r.Kind {
	case '~', '@', '&':
		s, _, err := parseCString(rest, 0)
		if err != nil {
			return r, false
		}
		r.Text = s
		return r, true
	case '^', '*', '+', '=':
		class := rest
		var results string
		if j := strings.IndexByte(rest, ','); j >= 0 {
			class, results = rest[:j], rest[j+1:]
		}
		r.Class = class
		p := &parser{s: results}
		data, err := p.results(0)
		if err != nil {
			return r, false
		}
		r.Data = data
		return r, true
	}
	return r, false
}

type parser struct {
	s   string
	pos int
}

func (p *parser) errf(format string, a ...any) error {
	return fmt.Errorf("gdbmi: at %d: "+format, append([]any{p.pos}, a...)...)
}

// results parses `name=value (, name=value)*` until end or the closing
// delimiter `end` (0 = end of string).
func (p *parser) results(end byte) (map[string]any, error) {
	out := map[string]any{}
	for p.pos < len(p.s) && p.s[p.pos] != end {
		name, val, err := p.result()
		if err != nil {
			return nil, err
		}
		if prev, dup := out[name]; dup {
			// Duplicate keys (rare in tuples): keep them all.
			if l, ok := prev.([]any); ok {
				out[name] = append(l, val)
			} else {
				out[name] = []any{prev, val}
			}
		} else {
			out[name] = val
		}
		if p.pos < len(p.s) && p.s[p.pos] == ',' {
			p.pos++
		}
	}
	return out, nil
}

func (p *parser) result() (string, any, error) {
	eq := strings.IndexByte(p.s[p.pos:], '=')
	if eq < 0 {
		return "", nil, p.errf("expected name=")
	}
	name := p.s[p.pos : p.pos+eq]
	p.pos += eq + 1
	v, err := p.value()
	return name, v, err
}

func (p *parser) value() (any, error) {
	if p.pos >= len(p.s) {
		return nil, p.errf("unexpected end")
	}
	switch p.s[p.pos] {
	case '"':
		s, n, err := parseCString(p.s, p.pos)
		if err != nil {
			return nil, err
		}
		p.pos = n
		return s, nil
	case '{':
		p.pos++
		m, err := p.results('}')
		if err != nil {
			return nil, err
		}
		p.pos++ // '}'
		return m, nil
	case '[':
		p.pos++
		var list []any
		for p.pos < len(p.s) && p.s[p.pos] != ']' {
			var v any
			var err error
			if c := p.s[p.pos]; c == '"' || c == '{' || c == '[' {
				v, err = p.value()
			} else {
				// list of results: keep the values, drop the names
				_, v, err = p.result()
			}
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			if p.pos < len(p.s) && p.s[p.pos] == ',' {
				p.pos++
			}
		}
		p.pos++ // ']'
		if list == nil {
			list = []any{}
		}
		return list, nil
	}
	return nil, p.errf("unexpected %q", p.s[p.pos])
}

// parseCString parses a C string literal starting at s[i] == '"' and
// returns the unescaped string and the index after the closing quote.
func parseCString(s string, i int) (string, int, error) {
	if i >= len(s) || s[i] != '"' {
		return "", i, fmt.Errorf("gdbmi: expected string")
	}
	var b strings.Builder
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		switch c {
		case '"':
			return b.String(), j + 1, nil
		case '\\':
			j++
			if j >= len(s) {
				return "", j, fmt.Errorf("gdbmi: bad escape")
			}
			switch e := s[j]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'e':
				b.WriteByte(0x1b)
			case '0', '1', '2', '3', '4', '5', '6', '7':
				k := j
				for k < len(s) && k < j+3 && s[k] >= '0' && s[k] <= '7' {
					k++
				}
				v, _ := strconv.ParseUint(s[j:k], 8, 8)
				b.WriteByte(byte(v))
				j = k - 1
			default:
				b.WriteByte(e)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", len(s), fmt.Errorf("gdbmi: unterminated string")
}

// Quote returns s as an MI C-string literal.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
