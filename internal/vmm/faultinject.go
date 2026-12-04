package vmm

// fault_inject: the Linux kernel's fault injection (failslab,
// fail_page_alloc, fail_usercopy, fail_function) configured through debugfs
// in the guest, to exercise the error paths of a driver: allocation
// failures, copy_from_user failures, a chosen function returning an error.
// Error paths are where drivers leak, double free and crash, and they almost
// never run in normal tests.
//
// Scoped mode (shell): injection is limited to one command, through the
// task filter and /proc/self/make-it-fail, and turned off afterwards; the
// rest of the system runs normally. Kernel threads (workqueues, interrupts)
// that the command triggers are not marked, so failures there are not
// injected in scoped mode.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// FaultOptions configures FaultInject.
type FaultOptions struct {
	Kind        string // slab | page_alloc | usercopy | function
	Function    string // kind function: the function to fail (must allow error injection)
	Retval      int    // kind function: the value it returns (e.g. -12 for -ENOMEM)
	Probability int    // percent of calls that fail (default 100 in scoped mode, 10 otherwise)
	Interval    int    // fail at most every Nth call (default 1)
	Times       int    // stop after N failures (default -1: no limit)
	Space       int    // let the first N bytes allocated pass (slab/page_alloc)
	Module      string // only fail calls with this loaded module on the stack (stack trace filter)
	Shell       string // scoped: run this command with injection limited to it
	// Sweep (with Shell): run the command again and again, failing
	// exactly its 1st, 2nd, ... injectable call (fail-nth), up to Sweep
	// runs, until it makes fewer calls than that or the kernel reports a
	// bug: every error path of the command, one at a time.
	Sweep   int
	Timeout time.Duration
	Off     bool // turn this kind off
}

// FaultResult reports what was set and, in scoped mode, what happened.
type FaultResult struct {
	Kind     string         `json:"kind"`
	State    string         `json:"state"` // on (system-wide) | scoped (on for the command, then off) | off
	Settings map[string]any `json:"settings,omitempty"`
	Injected int            `json:"injected"` // failures forced (dmesg "FAULT_INJECTION: forcing a failure")
	Exec     *ExecResultLit `json:"exec,omitempty"`
	Crashes  []events.Event `json:"crashes,omitempty"`
	Dmesg    string         `json:"dmesg,omitempty"` // the first injected failures with their stacks
	Sweep    []SweepRun     `json:"sweep,omitempty"`
	Message  string         `json:"message,omitempty"`
}

// SweepRun is one run of a sweep: the command with its nth call failed.
type SweepRun struct {
	N        int  `json:"n"`
	ExitCode int  `json:"exit_code"`
	Injected bool `json:"injected"` // false: the command made fewer than n calls (sweep done)
	Bug      bool `json:"kernel_bug,omitempty"`
}

// ExecResultLit is a command's result (as guest_exec returns it).
type ExecResultLit struct {
	ExitCode *int   `json:"exit_code,omitempty"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	TimedOut bool   `json:"timed_out,omitempty"`
}

var (
	faultDirs = map[string]string{"slab": "failslab", "page_alloc": "fail_page_alloc", "usercopy": "fail_usercopy", "function": "fail_function"}
	symRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,127}$`)
)

// FaultInject configures fault injection in a Linux guest.
func (m *Manager) FaultInject(ctx context.Context, id string, o FaultOptions) (*FaultResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "linux" {
		return nil, errors.New("fault_inject is for Linux guests; on Windows, Driver Verifier's low resources simulation does this (win_verifier)")
	}
	dir, ok := faultDirs[o.Kind]
	if !ok {
		return nil, fmt.Errorf("kind must be slab, page_alloc, usercopy or function, not %q", o.Kind)
	}
	if o.Kind == "function" && !o.Off && !symRe.MatchString(o.Function) {
		return nil, errors.New("kind function needs function: a kernel function marked ALLOW_ERROR_INJECTION (see /sys/kernel/debug/fail_function/injectable)")
	}
	if o.Module != "" && !symRe.MatchString(o.Module) {
		return nil, fmt.Errorf("invalid module name %q", o.Module)
	}
	scoped := o.Shell != ""
	if o.Probability <= 0 {
		o.Probability = 10
		if scoped {
			o.Probability = 100
		}
	}
	o.Probability = min(o.Probability, 100)
	if o.Interval <= 0 {
		o.Interval = 1
	}
	if o.Times == 0 {
		o.Times = -1
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	d := "/sys/kernel/debug/" + dir
	var sb strings.Builder
	// One script, so that the settings and the command race nothing.
	sb.WriteString(`set -u
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug 2>/dev/null
D=` + d + `
if [ ! -d "$D" ]; then echo "QFA_NOFAULT"; exit 97; fi
w() { printf '%s\n' "$2" > "$D/$1" 2>/dev/null || { echo "QFA_WRITE $1"; exit 98; }; }
`)
	if scoped && !o.Off {
		// Whatever happens, a scoped run leaves injection off.
		sb.WriteString(`trap 'printf "0\n" > "$D/probability" 2>/dev/null; [ -f "$D/task-filter" ] && printf "N\n" > "$D/task-filter" 2>/dev/null' EXIT
`)
	}
	if o.Off {
		sb.WriteString(`w probability 0; w times 0
[ -f "$D/inject" ] && printf '\n' > "$D/inject" 2>/dev/null
[ -f "$D/task-filter" ] && w task-filter N
echo QFA_OFF
`)
	} else {
		// probability is written last, once the filters are in place:
		// before that, every allocation in the system could fail
		// (including the script's own writes).
		fmt.Fprintf(&sb, "w probability 0; w interval %d; w times %d; w verbose 2\n", o.Interval, o.Times)
		if o.Space > 0 && (o.Kind == "slab" || o.Kind == "page_alloc") {
			fmt.Fprintf(&sb, "w space %d\n", o.Space)
		}
		if o.Kind == "slab" {
			sb.WriteString("w ignore-gfp-wait N\n")
		}
		if o.Kind == "page_alloc" {
			sb.WriteString("w ignore-gfp-wait N; w ignore-gfp-highmem N; w min-order 0\n")
		}
		if o.Kind == "function" {
			fmt.Fprintf(&sb, `printf '\n' > "$D/inject"
grep -qx %[1]s "$D/injectable" 2>/dev/null || grep -q '^%[1]s\s' "$D/injectable" 2>/dev/null || { echo "QFA_NOTINJECTABLE"; exit 96; }
w inject %[1]s
printf '%%s\n' %[2]d > "$D/%[1]s/retval" 2>/dev/null || true
`, o.Function, o.Retval)
		}
		if o.Module != "" {
			// The stack trace filter: only calls with the module's code
			// on the stack fail.
			fmt.Fprintf(&sb, `if [ -f "$D/require-start" ]; then
  s=$(cat /sys/module/%[1]s/sections/.text 2>/dev/null) || { echo "QFA_NOMODULE"; exit 95; }
  sz=$(awk '$1=="%[1]s"{print $2}' /proc/modules)
  # Modules live in the top 2 GiB (0xffffffff........), beyond the shell's
  # signed 64-bit arithmetic: add in the low 32 bits.
  case $s in 0xffffffff????????) ;; *) echo "QFA_NOMODULE"; exit 95 ;; esac
  lo=$(( 0x${s#0xffffffff} + sz ))
  [ $lo -le 4294967295 ] || lo=4294967295
  w require-start $s; w require-end $(printf '0xffffffff%%08x' $lo); w stacktrace-depth 32
else echo "QFA_NOFILTER"; exit 94; fi
`, o.Module)
		} else {
			sb.WriteString(`[ -f "$D/require-start" ] && { w require-start 0; w require-end 0xffffffffffffffff; }
`)
		}
		if scoped && o.Sweep > 0 {
			// fail-nth fails the task's nth injectable call whatever the
			// probability, but since Linux 6.11 the slab and page
			// allocators only consult fault injection while probability
			// is non-zero (a static key). With the task filter on and no
			// task marked make-it-fail, probability 100 fails nothing else.
			fmt.Fprintf(&sb, `[ -f "$D/task-filter" ] || { echo "QFA_NOFILTER"; exit 94; }
w task-filter Y; w probability 100
bugs() { dmesg | grep -cE 'BUG: |Oops|general protection fault|KASAN|UBSAN|WARNING: CPU'; }
n=1
while [ $n -le %d ]; do
  b0=$(dmesg | grep -c 'FAULT_INJECTION: forcing a failure'); k0=$(bugs)
  # Counting starts at the write, in the shell that runs the command: its
  # builtins and redirections (echo > /sys/..., the usual way to drive a
  # driver) count; a program it starts does not inherit fail-nth (fork
  # resets it), so a program swept must write its own fail-nth.
  # Whether the nth call happened is read back from fail-nth in the same
  # task (0 = injected): failures of __GFP_NOWARN allocations print
  # nothing. If the read's own open is the nth call, it fails: the
  # command made fewer calls, which also ends the sweep.
  QFA_N=$n /bin/sh -c 'echo $QFA_N > /proc/thread-self/fail-nth; eval "$QFA_CMD"; rc=$?
    read r < /proc/thread-self/fail-nth 2>/dev/null && echo "$r" >&3; exit $rc' > /tmp/qfa-fault.out 2> /tmp/qfa-fault.err 3> /tmp/qfa-fault.nth
  rc=$?
  sleep 0.2
  inj=0; [ "$(cat /tmp/qfa-fault.nth)" = 0 ] && inj=1
  [ $(dmesg | grep -c 'FAULT_INJECTION: forcing a failure') -gt $b0 ] && inj=1
  bug=$(( $(bugs) - k0 ))
  echo "QFA_SWEEP $n $rc $inj $bug"
  [ $bug -gt 0 ] && break
  [ $inj -eq 0 ] && break
  n=$((n+1))
done
echo "QFA_RC $rc"
echo "QFA_INJECTED $inj"
echo QFA_STDOUT; head -c 8192 /tmp/qfa-fault.out; echo; echo QFA_STDERR; head -c 8192 /tmp/qfa-fault.err; echo
echo QFA_DMESG; dmesg | grep -A24 'FAULT_INJECTION: forcing a failure' | tail -n 60
`, o.Sweep)
		} else if scoped {
			fmt.Fprintf(&sb, `w task-filter Y; w probability %d
before=$(dmesg | grep -c 'FAULT_INJECTION: forcing a failure')
echo QFA_BEGIN
(echo 1 > /proc/self/make-it-fail; exec /bin/sh -c "$QFA_CMD") > /tmp/qfa-fault.out 2> /tmp/qfa-fault.err
rc=$?
w probability 0; w task-filter N
[ -f "$D/inject" ] && printf '\n' > "$D/inject" 2>/dev/null
echo "QFA_RC $rc"
echo "QFA_INJECTED $(( $(dmesg | grep -c 'FAULT_INJECTION: forcing a failure') - before ))"
echo QFA_STDOUT; head -c 8192 /tmp/qfa-fault.out; echo; echo QFA_STDERR; head -c 8192 /tmp/qfa-fault.err; echo
echo QFA_DMESG; dmesg | grep -A24 'FAULT_INJECTION: forcing a failure' | tail -n 120
`, o.Probability)
		} else {
			fmt.Fprintf(&sb, `w task-filter N; w probability %d
echo QFA_ON
`, o.Probability)
		}
	}
	after := vm.Events.Last()
	ectx, cancel := context.WithTimeout(ctx, o.Timeout+30*time.Second)
	defer cancel()
	g := vm.QGA()
	env := []string{"QFA_CMD=" + o.Shell}
	res, err := g.Exec(ectx, "/usr/bin/env", append(env, "/bin/sh", "-c", sb.String()), nil, 64<<10)
	out := &FaultResult{Kind: o.Kind}
	if err != nil {
		// The guest agent went away: often the kernel crashed (and the
		// report may still be printing).
		wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
		vm.Events.Wait(wctx, after, []string{events.ClassCrash})
		wcancel()
		out.Crashes = vm.Events.Since(after, []string{events.ClassCrash})
		if len(out.Crashes) > 0 {
			out.State, out.Message = "crashed", "the kernel crashed while failures were injected (crash_report decodes it)"
			return out, nil
		}
		return nil, fmt.Errorf("guest agent: %w", err)
	}
	text := res.Stdout
	switch {
	case strings.Contains(text, "QFA_NOFAULT"):
		return nil, fmt.Errorf("the kernel has no %s fault injection: boot a kernel built with preset \"faults\" or \"fuzz\" (CONFIG_FAULT_INJECTION_DEBUG_FS and %s)", o.Kind, faultConfig[o.Kind])
	case strings.Contains(text, "QFA_NOTINJECTABLE"):
		return nil, fmt.Errorf("%s does not allow error injection (only functions marked ALLOW_ERROR_INJECTION do: see /sys/kernel/debug/fail_function/injectable)", o.Function)
	case strings.Contains(text, "QFA_NOMODULE"):
		return nil, fmt.Errorf("module %s is not loaded", o.Module)
	case strings.Contains(text, "QFA_NOFILTER"):
		return nil, errors.New("this kernel has no stack trace filter for fault injection (CONFIG_FAULT_INJECTION_STACKTRACE_FILTER; preset \"faults\" or \"fuzz\")")
	case strings.Contains(text, "QFA_WRITE"):
		return nil, fmt.Errorf("fault injection setting refused: %s", strings.TrimSpace(text))
	}
	out.Settings = map[string]any{"probability": o.Probability, "interval": o.Interval, "times": o.Times}
	if o.Module != "" {
		out.Settings["module"] = o.Module
	}
	if o.Kind == "function" {
		out.Settings["function"], out.Settings["retval"] = o.Function, o.Retval
	}
	switch {
	case o.Off:
		out.State, out.Settings = "off", nil
	case !scoped:
		out.State = "on"
		out.Message = "injecting system-wide until fault_inject off=true; with a high probability, other processes fail too"
	default:
		out.State = "scoped"
		ex := &ExecResultLit{}
		if m := regexp.MustCompile(`QFA_RC (\d+)`).FindStringSubmatch(text); m != nil {
			n, _ := strconv.Atoi(m[1])
			ex.ExitCode = &n
		}
		if m := regexp.MustCompile(`QFA_INJECTED (-?\d+)`).FindStringSubmatch(text); m != nil {
			out.Injected, _ = strconv.Atoi(m[1])
		}
		for _, m := range regexp.MustCompile(`QFA_SWEEP (\d+) (\d+) (-?\d+) (-?\d+)`).FindAllStringSubmatch(text, -1) {
			n, _ := strconv.Atoi(m[1])
			rc, _ := strconv.Atoi(m[2])
			inj, _ := strconv.Atoi(m[3])
			bug, _ := strconv.Atoi(m[4])
			out.Sweep = append(out.Sweep, SweepRun{N: n, ExitCode: rc, Injected: inj > 0, Bug: bug > 0})
		}
		if len(out.Sweep) > 0 {
			out.Injected = 0
			for _, r := range out.Sweep {
				if r.Injected {
					out.Injected++
				}
			}
		}
		ex.Stdout = between(text, "QFA_STDOUT\n", "\nQFA_STDERR")
		ex.Stderr = between(text, "QFA_STDERR\n", "\nQFA_DMESG")
		if i := strings.Index(text, "QFA_DMESG\n"); i >= 0 {
			out.Dmesg = tailStr(text[i+len("QFA_DMESG\n"):], 6<<10)
		}
		out.Exec = ex
		// A crash in an error path can take a moment to be printed.
		wctx, wcancel := context.WithTimeout(ctx, 3*time.Second)
		vm.Events.Wait(wctx, after, []string{events.ClassCrash})
		wcancel()
		out.Crashes = vm.Events.Since(after, []string{events.ClassCrash})
		if len(out.Sweep) > 0 {
			last := out.Sweep[len(out.Sweep)-1]
			switch {
			case last.Bug:
				out.Message = fmt.Sprintf("failing call %d made the kernel report a bug (crash_report decodes it)", last.N)
			case len(out.Crashes) > 0:
				out.Message = "the kernel reported a crash during the sweep (crash_report decodes it)"
			case !last.Injected:
				out.Message = fmt.Sprintf("swept all %d injectable calls of the command: no kernel bug", last.N-1)
			default:
				out.Message = fmt.Sprintf("swept %d calls (the sweep limit) without a kernel bug", last.N)
			}
		} else if len(out.Crashes) > 0 {
			out.Message = "the kernel reported a crash during the command (crash_report decodes it)"
		} else if out.Injected == 0 {
			out.Message = "no failure was injected: the command made no matching call (or not from its own task: work done by kernel threads is not covered in scoped mode)"
		}
	}
	return out, nil
}

var faultConfig = map[string]string{"slab": "CONFIG_FAILSLAB", "page_alloc": "CONFIG_FAIL_PAGE_ALLOC",
	"usercopy": "CONFIG_FAULT_INJECTION_USERCOPY", "function": "CONFIG_FAIL_FUNCTION"}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		s = s[:j]
	}
	return strings.TrimSuffix(s, "\n")
}

func tailStr(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
