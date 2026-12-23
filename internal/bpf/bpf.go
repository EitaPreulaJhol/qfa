// Package bpf is bpf_run's part that needs no Linux: what qfa-server and its
// guest helper tell each other, and how bpftrace's output is read.
package bpf

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Spec has the helper run a program.
type Spec struct {
	Program  string `json:"program"`
	Shell    string `json:"shell,omitempty"`   // a command to run meanwhile
	Seconds  int    `json:"seconds,omitempty"` // or how long to watch
	TimeoutS int    `json:"timeout_s"`
	Unsafe   bool   `json:"unsafe,omitempty"`
	Top      int    `json:"top"`
	MaxBytes int    `json:"max_bytes"`
}

// Bucket is one of a histogram's. Without Min it is all below, without Max
// all above.
type Bucket struct {
	Min   *int64 `json:"min,omitempty"`
	Max   *int64 `json:"max,omitempty"`
	Count int64  `json:"count"`
}

// Entry is what a map has under one key.
type Entry struct {
	Key     string   `json:"key,omitempty"`
	Stack   []string `json:"stack,omitempty"` // of the key, innermost first
	Value   any      `json:"value,omitempty"`
	Buckets []Bucket `json:"buckets,omitempty"`
}

// Map is a map as it was printed: a value, a histogram, or entries, the
// largest first.
type Map struct {
	Name    string   `json:"name"`
	Value   any      `json:"value,omitempty"`
	Buckets []Bucket `json:"buckets,omitempty"`
	Entries []Entry  `json:"entries,omitempty"`
	More    int      `json:"more_entries,omitempty"`
}

// Result is what a program found.
type Result struct {
	Maps      []Map    `json:"maps"`              // as they were last printed
	Earlier   []Map    `json:"earlier,omitempty"` // printed before that, in order
	Output    string   `json:"output,omitempty"`  // printf and the like
	Truncated bool     `json:"output_truncated,omitempty"`
	Probes    int      `json:"probes"`
	Lost      int64    `json:"lost_events,omitempty"`
	ExitCode  *int     `json:"exit_code,omitempty"` // of the command
	TimedOut  bool     `json:"timed_out,omitempty"`
	Stdout    string   `json:"stdout,omitempty"`
	Stderr    string   `json:"stderr,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

var tracedRe = regexp.MustCompile(`\bTRACED\b`)

// Traced puts the command's cgroup in for the word TRACED; ok tells whether
// it was there.
func Traced(program string, cgroup uint64) (string, bool) {
	if !tracedRe.MatchString(program) {
		return program, false
	}
	return tracedRe.ReplaceAllString(program, fmt.Sprintf("(cgroup == %d)", cgroup)), true
}

// Reader collects bpftrace's JSON lines.
type Reader struct {
	Result
	Top, MaxBytes int
	out           strings.Builder
	earlier       int
	skipped       int
}

// Line takes one line of output.
func (r *Reader) Line(b []byte) {
	if len(bytes.TrimSpace(b)) == 0 {
		return
	}
	var l struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(b, &l) != nil || l.Type == "" {
		r.text(string(b))
		return
	}
	switch l.Type {
	case "attached_probes":
		var d struct{ Probes int }
		_ = json.Unmarshal(l.Data, &d)
		r.Probes = d.Probes
	case "lost_events":
		var d struct{ Events int64 }
		_ = json.Unmarshal(l.Data, &d)
		r.Lost += d.Events
	case "map", "hist", "lhist", "stats":
		var d map[string]json.RawMessage
		if json.Unmarshal(l.Data, &d) != nil {
			r.text(string(b))
			return
		}
		for name, v := range d {
			r.put(r.parse(name, v))
		}
	default: // printf, time, cat, join, value, ...
		var s string
		if json.Unmarshal(l.Data, &s) != nil {
			s = string(l.Data) + "\n"
		}
		r.text(s)
	}
}

func (r *Reader) text(s string) {
	if room := r.MaxBytes - r.out.Len(); len(s) > room {
		s, r.Truncated = strings.ToValidUTF8(s[:max(room, 0)], ""), true
		r.MaxBytes = r.out.Len() + len(s) // nothing after a gap
	}
	r.out.WriteString(s)
}

func (r *Reader) put(m Map) {
	i := slices.IndexFunc(r.Maps, func(x Map) bool { return x.Name == m.Name })
	if i < 0 {
		r.Maps = append(r.Maps, m)
		return
	}
	if m.Value == nil && m.Buckets == nil && m.Entries == nil {
		return // cleared, and printed once more at the end
	}
	old := r.Maps[i]
	r.Maps[i] = m
	b, _ := json.Marshal(old)
	if r.earlier += len(b); r.earlier > r.MaxBytes {
		r.skipped++
		return
	}
	r.Earlier = append(r.Earlier, old)
}

// parse reads a map: nothing in the output says whether it has keys.
func (r *Reader) parse(name string, v json.RawMessage) Map {
	m := Map{Name: name}
	var keyed map[string]json.RawMessage
	if json.Unmarshal(v, &keyed) != nil || isStats(keyed) {
		m.Value, m.Buckets = value(v)
		return m
	}
	for k, x := range keyed {
		e := Entry{}
		e.Key, e.Stack = splitKey(k)
		e.Value, e.Buckets = value(x)
		m.Entries = append(m.Entries, e)
	}
	slices.SortFunc(m.Entries, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(weight(b), weight(a)), cmp.Compare(a.Key, b.Key), slices.Compare(a.Stack, b.Stack))
	})
	if n := len(m.Entries); r.Top > 0 && n > r.Top {
		m.Entries, m.More = m.Entries[:r.Top], n-r.Top
	}
	return m
}

func isStats(m map[string]json.RawMessage) bool {
	return len(m) == 3 && m["count"] != nil && m["average"] != nil && m["total"] != nil
}

func value(b json.RawMessage) (any, []Bucket) {
	var h []map[string]any
	if json.Unmarshal(b, &h) == nil && len(h) > 0 && h[0]["count"] != nil {
		var l, out []Bucket
		if json.Unmarshal(b, &l) == nil {
			for _, x := range l {
				if x.Count != 0 {
					out = append(out, x)
				}
			}
			if out == nil {
				out = []Bucket{}
			}
			return nil, out
		}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber() // 64 bits
	var v any
	_ = d.Decode(&v)
	return v, nil
}

func weight(e Entry) (n float64) {
	v := e.Value
	if m, ok := v.(map[string]any); ok { // stats
		v = m["total"]
	}
	if x, ok := v.(json.Number); ok {
		n, _ = x.Float64()
	}
	for _, b := range e.Buckets {
		n += float64(b.Count)
	}
	return n
}

var (
	stackRe  = regexp.MustCompile(`\n(?:[ \t]+[^\n]*\n)+`)
	commasRe = regexp.MustCompile(`,{2,}`)
)

// splitKey takes the stacks out of a key.
func splitKey(k string) (string, []string) {
	if strings.Contains(k, `\n        `) { // version 0.23 escapes them twice
		k = strings.ReplaceAll(k, `\n`, "\n")
	}
	var stack []string
	rest := stackRe.ReplaceAllStringFunc(k, func(s string) string {
		if stack != nil {
			stack = append(stack, "--")
		}
		for _, f := range strings.Split(strings.Trim(s, "\n"), "\n") {
			if f = strings.TrimSpace(f); f != "" && f != "0" {
				stack = append(stack, f)
			}
		}
		return ""
	})
	if stack == nil {
		return k, nil
	}
	return strings.Trim(commasRe.ReplaceAllString(rest, ","), ", \n"), stack
}

// Finish ends the reading.
func (r *Reader) Finish() *Result {
	r.Output = r.out.String()
	if r.Maps == nil {
		r.Maps = []Map{}
	}
	slices.SortStableFunc(r.Maps, func(a, b Map) int { return cmp.Compare(a.Name, b.Name) })
	if r.skipped > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d maps printed in between were left out (max_bytes)", r.skipped))
	}
	if r.Lost > 0 {
		r.Notes = append(r.Notes, "events were lost: count in maps rather than printf for each, or filter")
	}
	return &r.Result
}
