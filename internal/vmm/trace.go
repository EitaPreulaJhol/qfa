package vmm

// trace_run: ftrace in a Linux guest around one command, summarized. The
// trace is scoped to the command's process and its children (set_ftrace_pid
// and set_event_pid with the fork options), so the rest of the system does
// not drown it; the aggregation (calls and time per function, counts per
// event) happens in the guest, since raw traces are large.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// TraceOptions configures TraceRun.
type TraceOptions struct {
	Shell     string
	Mode      string   // function | function_graph | events (default: events if Events or Probes, else function_graph)
	Functions []string // ftrace filters: "qfa_*", "vfs_read", ":mod:qfa_hello"
	Module    string   // shorthand for ":mod:<module>" (the module must be loaded)
	Events    []string // tracepoints: "sched:sched_switch", "kmem:kmalloc", "irq:*"
	Probes    []string // kprobe_events definitions: "p:open do_sys_openat2 dfd=%di", "r:open_ret do_sys_openat2 ret=$retval"
	AllTasks  bool     // trace the whole system, not only the command
	MaxBytes  int
	BufferKB  int
	Timeout   time.Duration
}

// TraceEntry is one row of the summary.
type TraceEntry struct {
	Name    string  `json:"name"`
	Count   int64   `json:"count"`
	TotalUS float64 `json:"total_us,omitempty"` // function_graph: time spent, children included
}

// TraceResult is a trace and its summary.
type TraceResult struct {
	Mode      string         `json:"mode"`
	Summary   []TraceEntry   `json:"summary"` // top functions or events
	Lines     int            `json:"lines"`
	Lost      int64          `json:"lost_events,omitempty"` // overrun: raise buffer_kb or narrow the filters
	Trace     string         `json:"trace"`
	Truncated bool           `json:"trace_truncated,omitempty"`
	Exec      *ExecResultLit `json:"exec"`
	Message   string         `json:"message,omitempty"`
}

var (
	traceFilterRe = regexp.MustCompile(`^[A-Za-z0-9_*?.:\[\]!-]{1,128}$`)
	traceEventRe  = regexp.MustCompile(`^[A-Za-z0-9_*]{1,64}(:[A-Za-z0-9_*]{1,64})?$`)
	probeRe       = regexp.MustCompile(`^[pr](:[A-Za-z0-9_/]+)? [A-Za-z0-9_.+:]+( [A-Za-z0-9_]+=[A-Za-z0-9_%$+()@:.-]+)*$`)
	probeNameRe   = regexp.MustCompile(`^[pr]:(?:([A-Za-z0-9_]+)/)?([A-Za-z0-9_]+) `)
)

// TraceRun traces one command in a Linux guest.
func (m *Manager) TraceRun(ctx context.Context, id string, o TraceOptions) (*TraceResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "linux" {
		return nil, errors.New("trace_run is for Linux guests; win_trace for Windows")
	}
	if o.Shell == "" {
		return nil, errors.New("shell: the command to trace")
	}
	if o.Module != "" {
		o.Functions = append(o.Functions, ":mod:"+o.Module)
	}
	if o.Mode == "" {
		o.Mode = "function_graph"
		if len(o.Events) > 0 || len(o.Probes) > 0 {
			o.Mode = "events"
		}
	}
	if o.Mode != "function" && o.Mode != "function_graph" && o.Mode != "events" {
		return nil, fmt.Errorf("mode must be function, function_graph or events, not %q", o.Mode)
	}
	if o.Mode != "events" && len(o.Functions) == 0 && !o.AllTasks {
		// Tracing every kernel function of one command is fine; of the
		// whole system it is not.
		o.Functions = nil
	}
	for _, f := range o.Functions {
		if !traceFilterRe.MatchString(f) {
			return nil, fmt.Errorf("invalid function filter %q", f)
		}
	}
	for _, e := range o.Events {
		if !traceEventRe.MatchString(e) {
			return nil, fmt.Errorf("invalid event %q (system:event, wildcards allowed)", e)
		}
	}
	var probeEvents []string
	for i, p := range o.Probes {
		if len(p) > 512 || !probeRe.MatchString(p) {
			return nil, fmt.Errorf("invalid probe %q (kprobe_events syntax: 'p:name symbol[+offs] [arg=fetch...]' or 'r:name symbol ret=$retval')", p)
		}
		// Every probe goes to the qfa group, named if it was not.
		mm := probeNameRe.FindStringSubmatch(p + " ")
		name := fmt.Sprintf("probe%d", i)
		if mm != nil {
			name = mm[2]
			p = p[:1] + ":qfa/" + name + p[len(mm[0])-1:]
		} else {
			p = p[:1] + ":qfa/" + name + p[1:]
		}
		o.Probes[i] = p
		probeEvents = append(probeEvents, "qfa:"+name)
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 32 << 10
	}
	if o.BufferKB <= 0 {
		o.BufferKB = 16 << 10
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, `T=/sys/kernel/tracing
[ -d $T/events ] || mount -t tracefs nodev $T 2>/dev/null
[ -d $T/events ] || { echo QFA_NOTRACEFS; exit 97; }
w() { printf '%%s\n' "$2" > "$T/$1" 2>/dev/null || { echo "QFA_WRITE $1 $2"; exit 98; }; }
a() { printf '%%s\n' "$2" >> "$T/$1" 2>/dev/null || { echo "QFA_WRITE $1 $2"; exit 98; }; }
cleanup() {
  echo 0 > $T/tracing_on; echo nop > $T/current_tracer; echo > $T/set_event
  echo > $T/set_ftrace_filter; echo > $T/set_ftrace_pid; echo > $T/set_event_pid
  [ -d $T/events/qfa ] && grep '^[pr]:qfa/' $T/kprobe_events | sed 's/^[pr]:\([^ ]*\).*/-:\1/' >> $T/kprobe_events
  true
}
cleanup
echo > $T/trace
w buffer_size_kb %d
`, o.BufferKB)
	for _, p := range o.Probes {
		fmt.Fprintf(&sb, "a kprobe_events %s\n", shQuote(p))
	}
	for _, f := range o.Functions {
		fmt.Fprintf(&sb, "a set_ftrace_filter %s\n", shQuote(f))
	}
	switch o.Mode {
	case "function":
		sb.WriteString("grep -qw function $T/available_tracers || { echo QFA_NOTRACER function; exit 96; }\nw current_tracer function\n")
	case "function_graph":
		sb.WriteString("grep -qw function_graph $T/available_tracers || { echo QFA_NOTRACER function_graph; exit 96; }\nw current_tracer function_graph\nw options/funcgraph-proc 1\n")
	}
	for _, e := range append(append([]string{}, o.Events...), probeEvents...) {
		fmt.Fprintf(&sb, "a set_event %s\n", shQuote(e))
	}
	sb.WriteString("echo 1 > $T/options/function-fork 2>/dev/null; echo 1 > $T/options/event-fork 2>/dev/null\n")
	if o.AllTasks {
		sb.WriteString(`w tracing_on 1
/bin/sh -c "$QFA_CMD" > /tmp/qfa-trace.out 2> /tmp/qfa-trace.err
rc=$?
`)
	} else {
		// The command's own shell puts its pid in the filters, then runs it.
		sb.WriteString(`/bin/sh -c 'T=/sys/kernel/tracing; echo $$ > $T/set_ftrace_pid; echo $$ > $T/set_event_pid; echo 1 > $T/tracing_on; eval "$QFA_CMD"' > /tmp/qfa-trace.out 2> /tmp/qfa-trace.err
rc=$?
`)
	}
	fmt.Fprintf(&sb, `echo 0 > $T/tracing_on
grep -v '^#' $T/trace > /tmp/qfa-trace.txt
echo "QFA_RC $rc"
echo "QFA_LINES $(wc -l < /tmp/qfa-trace.txt)"
echo "QFA_LOST $(cat $T/per_cpu/cpu*/stats 2>/dev/null | awk '/^overrun:/{s+=$2} END{print s+0}')"
echo QFA_SUMMARY
if [ "$(cat $T/current_tracer)" = function_graph ]; then
  # Columns are separated by '|' (CPU, with funcgraph-proc the task, the
  # duration, the function); the last two are the duration and the call.
  awk -F'|' 'NF>=2 { d=$(NF-1); sub(/.*\)/,"",d); u=(d ~ /us/); gsub(/[^0-9.]/,"",d); f=$NF; sub(/ \[[A-Za-z0-9_]+\]/,"",f);
    if (f ~ /\/\*/) { sub(/.*\/\* */,"",f); sub(/ *\*\/.*/,"",f) } else if (f ~ /\(\);/) { gsub(/[ (){};]/,"",f) } else next;
    if (u && d != "") { t[f]+=d; c[f]++ } } END { for (f in t) printf "%%s %%d %%.3f\n", f, c[f], t[f] }' /tmp/qfa-trace.txt | sort -k3 -rn | head -60
else
  awk '{ for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+\.[0-9]+:$/) { n=$(i+1); sub(/:$/,"",n); print n; break } }' /tmp/qfa-trace.txt | sort | uniq -c | sort -rn | head -60 | awk '{print $2, $1, 0}'
fi
echo QFA_STDOUT; head -c 8192 /tmp/qfa-trace.out; echo; echo QFA_STDERR; head -c 8192 /tmp/qfa-trace.err; echo
echo QFA_TRACE
head -c %d /tmp/qfa-trace.txt
`, o.MaxBytes+1)
	sb.WriteString("cleanup\n")

	ectx, cancel := context.WithTimeout(ctx, o.Timeout+30*time.Second)
	defer cancel()
	res, err := vm.QGA().Exec(ectx, "/usr/bin/env", []string{"QFA_CMD=" + o.Shell, "/bin/sh", "-c", sb.String()}, nil, o.MaxBytes+128<<10)
	if err != nil {
		return nil, fmt.Errorf("guest agent: %w", err)
	}
	text := res.Stdout
	switch {
	case strings.Contains(text, "QFA_NOTRACEFS"):
		return nil, errors.New("the kernel has no tracefs (CONFIG_FTRACE)")
	case strings.Contains(text, "QFA_NOTRACER"):
		return nil, fmt.Errorf("the kernel has no %s tracer: boot a kernel built by a newer qfa (its baseline has CONFIG_FUNCTION_GRAPH_TRACER), or use mode events", strings.Fields(text[strings.Index(text, "QFA_NOTRACER"):])[1])
	case strings.Contains(text, "QFA_WRITE"):
		l := text[strings.Index(text, "QFA_WRITE"):]
		if i := strings.IndexByte(l, '\n'); i > 0 {
			l = l[:i]
		}
		return nil, fmt.Errorf("tracefs refused %q: no such function/event, or a module that is not loaded (see available_filter_functions / available_events)", strings.TrimPrefix(l, "QFA_WRITE "))
	}
	out := &TraceResult{Mode: o.Mode, Summary: []TraceEntry{}, Exec: &ExecResultLit{}}
	if m := regexp.MustCompile(`QFA_RC (\d+)`).FindStringSubmatch(text); m != nil {
		n, _ := strconv.Atoi(m[1])
		out.Exec.ExitCode = &n
	}
	if m := regexp.MustCompile(`QFA_LINES (\d+)`).FindStringSubmatch(text); m != nil {
		out.Lines, _ = strconv.Atoi(m[1])
	}
	if m := regexp.MustCompile(`QFA_LOST (\d+)`).FindStringSubmatch(text); m != nil {
		out.Lost, _ = strconv.ParseInt(m[1], 10, 64)
	}
	for _, l := range strings.Split(between(text, "QFA_SUMMARY\n", "\nQFA_STDOUT"), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 {
			continue
		}
		c, _ := strconv.ParseInt(f[1], 10, 64)
		t, _ := strconv.ParseFloat(f[2], 64)
		out.Summary = append(out.Summary, TraceEntry{Name: f[0], Count: c, TotalUS: t})
	}
	out.Exec.Stdout = between(text, "QFA_STDOUT\n", "\nQFA_STDERR")
	out.Exec.Stderr = between(text, "QFA_STDERR\n", "\nQFA_TRACE")
	if i := strings.Index(text, "QFA_TRACE\n"); i >= 0 {
		out.Trace = text[i+len("QFA_TRACE\n"):]
		if len(out.Trace) > o.MaxBytes {
			out.Trace, out.Truncated = out.Trace[:o.MaxBytes], true
		}
	}
	switch {
	case out.Lines == 0:
		out.Message = "nothing traced: the command made no matching call (with the default scope, only its own process and children are traced; all_tasks widens it)"
	case out.Lost > 0:
		out.Message = "events were lost (buffer overrun): narrow the functions/events or raise buffer_kb"
	}
	return out, nil
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
