package vmm

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

//go:embed qfa_sktrace.py
var qfaSKTracePy []byte

// SKTraceOptions configures WinSKTrace.
type SKTraceOptions struct {
	Duration time.Duration // how long to trace (or the Shell's timeout)
	MaxHits  int           // stop counting after this many calls
	// Shell, if set, runs in the guest (cmd.exe /c) while tracing, and the
	// trace ends when it does.
	Shell string
}

// SKCaller is an NT function that made secure calls.
type SKCaller struct {
	Addr     string `json:"addr"`
	Function string `json:"function,omitempty"`
	Count    int    `json:"count"`
}

// SKCallStat counts one secure service.
type SKCallStat struct {
	SSCN    int        `json:"sscn"`
	Count   int        `json:"count"`
	Callers []SKCaller `json:"callers"`
}

// SKTraceResult is returned by WinSKTrace.
type SKTraceResult struct {
	Hits         int          `json:"hits"`
	LimitReached bool         `json:"limit_reached,omitempty"`
	DurationS    float64      `json:"duration_s"`
	Calls        []SKCallStat `json:"calls"`
	ShellOutput  string       `json:"shell_output,omitempty"`
	Message      string       `json:"message,omitempty"`
}

var (
	kdAddrRe = regexp.MustCompile("(?m)^([0-9a-f]{8}`[0-9a-f]{8})\\s+nt!VslpEnterIumSecureMode\\b")
	// ln output: "(fffff807`eb4c1234)   nt!VslCreateSecureSection+0x5c   |  (...)"
	kdLnRe = regexp.MustCompile("\\(([0-9a-f]{8}`[0-9a-f]{8})\\)\\s+(\\S+)")
)

// kdRun runs commands on a kd session, breaking in first if the target
// runs and resuming it afterwards.
func (m *Manager) kdRun(ctx context.Context, vm *VM, cmd string, wait time.Duration) (string, error) {
	running := !kdBroken(vm)
	if running {
		if r, err := m.KDBreak(ctx, vm.ID, time.Minute); err != nil {
			return "", err
		} else if r.State != "broken" {
			return "", errors.New("kd did not break in within a minute")
		}
	}
	res, err := m.KDCommand(ctx, vm.ID, cmd, wait)
	if running {
		if _, gerr := m.KDCommand(ctx, vm.ID, "g", 2*time.Second); err == nil {
			err = gerr
		}
	}
	if err != nil {
		return "", err
	}
	return res.Output, nil
}

// WinSKTrace counts the secure calls (VTL0 -> VTL1) NT makes for a while:
// per secure service call number (SSCN), with the NT functions that made
// them. It uses a gdb hardware breakpoint on nt!VslpEnterIumSecureMode that
// never stops the guest, and kd for the symbols.
func (m *Manager) WinSKTrace(ctx context.Context, id string, o SKTraceOptions) (*SKTraceResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("not a Windows VM")
	}
	if vm.kdSession() == nil {
		return nil, errors.New("kd is not attached: kd_attach first (it resolves nt!VslpEnterIumSecureMode and the callers)")
	}
	if vm.Debugging() {
		return nil, errors.New("gdb is attached: dbg_detach first (sk_trace uses its own gdb session)")
	}
	if o.Duration <= 0 {
		o.Duration = 30 * time.Second
	}
	if o.MaxHits <= 0 {
		o.MaxHits = 5000
	}
	out, err := m.kdRun(ctx, vm, "x nt!VslpEnterIumSecureMode", 5*time.Minute)
	if err != nil {
		return nil, err
	}
	mm := kdAddrRe.FindStringSubmatch(out)
	if mm == nil {
		return nil, fmt.Errorf("kd did not resolve nt!VslpEnterIumSecureMode: %s", lastLine(out))
	}
	entry, _ := strconv.ParseUint(strings.ReplaceAll(mm[1], "`", ""), 16, 64)

	if _, err := m.DebugAttach(ctx, id, AttachOptions{}); err != nil {
		return nil, fmt.Errorf("attach gdb: %w", err)
	}
	detach := func() { m.DebugDetach(context.WithoutCancel(ctx), id) }
	py := filepath.Join(vm.RunDir(), "qfa_sktrace.py")
	if err := os.WriteFile(py, qfaSKTracePy, 0o644); err != nil {
		detach()
		return nil, err
	}
	for _, c := range []string{"source " + py, fmt.Sprintf("python qfa_sktrace_start(0x%x, %d)", entry, o.MaxHits)} {
		if r, err := m.DebugCommand(ctx, id, c, time.Second, 4096); err != nil {
			detach()
			return nil, fmt.Errorf("%s: %w", c, err)
		} else if strings.Contains(r.Output, "Error") || strings.Contains(r.Output, "Traceback") {
			detach()
			return nil, fmt.Errorf("%s: %s", c, r.Output)
		}
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "sk_trace", Source: "qfa", Detail: "tracing secure calls"})
	start := time.Now()
	if _, err := m.DebugContinue(ctx, id, 0); err != nil {
		detach()
		return nil, err
	}
	res := &SKTraceResult{Calls: []SKCallStat{}}
	if o.Shell != "" {
		cctx, cancel := context.WithTimeout(ctx, o.Duration)
		r, err := vm.QGA().Exec(cctx, `C:\Windows\System32\cmd.exe`, []string{"/c", o.Shell}, nil, 64<<10)
		cancel()
		if err != nil {
			res.ShellOutput = "error: " + err.Error()
		} else {
			res.ShellOutput = tailStr(r.Stdout+r.Stderr, 4096)
		}
	} else {
		select {
		case <-ctx.Done():
		case <-time.After(o.Duration):
		}
	}
	res.DurationS = time.Since(start).Seconds()
	if _, err := m.DebugInterrupt(context.WithoutCancel(ctx), id); err != nil {
		detach()
		return nil, err
	}
	r, err := m.DebugCommand(context.WithoutCancel(ctx), id, "python qfa_sktrace_dump()", time.Second, 1<<20)
	detach()
	if err != nil {
		return nil, err
	}
	i := strings.Index(r.Output, "qfa-sktrace:{")
	if i < 0 {
		return nil, fmt.Errorf("tracer output: %s", tailStr(r.Output, 500))
	}
	var raw struct {
		Hits  int  `json:"hits"`
		Limit bool `json:"limit_reached"`
		Calls map[string]struct {
			Count   int            `json:"count"`
			Callers map[string]int `json:"callers"`
		} `json:"calls"`
	}
	line, _, _ := strings.Cut(r.Output[i+len("qfa-sktrace:"):], "\n")
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return nil, fmt.Errorf("tracer output: %w", err)
	}
	res.Hits, res.LimitReached = raw.Hits, raw.Limit
	addrs := map[string]bool{}
	for k, v := range raw.Calls {
		n, _ := strconv.Atoi(k)
		st := SKCallStat{SSCN: n, Count: v.Count}
		for a, c := range v.Callers {
			st.Callers = append(st.Callers, SKCaller{Addr: a, Count: c})
			addrs[a] = true
		}
		sort.Slice(st.Callers, func(i, j int) bool { return st.Callers[i].Count > st.Callers[j].Count })
		res.Calls = append(res.Calls, st)
	}
	sort.Slice(res.Calls, func(i, j int) bool {
		if res.Calls[i].Count != res.Calls[j].Count {
			return res.Calls[i].Count > res.Calls[j].Count
		}
		return res.Calls[i].SSCN < res.Calls[j].SSCN
	})
	// Name the callers with kd (one ln per address, at most 64).
	names := map[string]string{}
	var list []string
	for a := range addrs {
		list = append(list, a)
	}
	sort.Strings(list)
	if len(list) > 64 {
		list = list[:64]
	}
	if len(list) > 0 {
		cmd := ""
		for i, a := range list {
			if i > 0 {
				cmd += "; "
			}
			cmd += "ln " + a
		}
		if out, err := m.kdRun(ctx, vm, cmd, 5*time.Minute); err == nil {
			for _, mm := range kdLnRe.FindAllStringSubmatch(out, -1) {
				if a, ok := lnTarget(mm[1], mm[2]); ok {
					names[a] = mm[2]
				}
			}
		} else {
			res.Message = "callers not named: " + err.Error()
		}
	}
	for i := range res.Calls {
		for j := range res.Calls[i].Callers {
			c := &res.Calls[i].Callers[j]
			c.Function = names[c.Addr]
		}
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "sk_trace", Source: "qfa",
		Detail: fmt.Sprintf("%d secure calls, %d services in %.0f s", res.Hits, len(res.Calls), res.DurationS)})
	return res, nil
}

// lnTarget turns one "(SYMADDR)   mod!Func+0xOFF" of kd's ln output into
// the address it names (SYMADDR+OFF, as "0x..." without leading zeros).
func lnTarget(symAddr, name string) (string, bool) {
	a, err := strconv.ParseUint(strings.ReplaceAll(symAddr, "`", ""), 16, 64)
	if err != nil {
		return "", false
	}
	if _, off, ok := strings.Cut(name, "+0x"); ok {
		o, err := strconv.ParseUint(off, 16, 64)
		if err != nil {
			return "", false
		}
		a += o
	}
	return fmt.Sprintf("0x%x", a), true
}
