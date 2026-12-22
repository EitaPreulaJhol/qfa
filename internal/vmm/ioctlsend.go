package vmm

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"qfa/internal/devio"
	"qfa/internal/events"
	"qfa/internal/qga"
)

// ioctl_send: calls on a device of the guest, made by qfa's helper, with
// what each returned and, when the kernel crashes, which one did it.

// IoctlOptions are the calls (devio.Spec) and what to say about them.
type IoctlOptions struct {
	devio.Spec
	Modules   []string      // module builds, for the crash report
	Cov       CovOptions    // with Coverage: KernelBuild, ModuleDirs, ModuleSrcs, Filter, MaxFuncs
	CrashWait time.Duration // after the calls, how long a crash may take to show
}

// IoctlPointer is what a call left in memory its input points to.
type IoctlPointer struct {
	At      int    `json:"at"`
	Len     int    `json:"len"`
	Dump    string `json:"hexdump"`
	PastEnd int    `json:"past_end,omitempty"`
}

// IoctlCall is one call and how it went.
type IoctlCall struct {
	Call      int            `json:"call"` // index
	Op        string         `json:"op"`
	Code      string         `json:"code,omitempty"`
	Decoded   string         `json:"decoded,omitempty"`
	Outcome   string         `json:"outcome"` // ok, error, crash, hang or not run
	Status    string         `json:"status,omitempty"`
	Message   string         `json:"message,omitempty"`
	Ret       int64          `json:"ret"`
	OutLen    int            `json:"out_len,omitempty"`
	Out       string         `json:"out,omitempty"` // hexdump
	Truncated bool           `json:"out_truncated,omitempty"`
	PastEnd   int            `json:"past_end,omitempty"` // bytes the driver wrote after the end of the buffer
	Pointers  []IoctlPointer `json:"pointers,omitempty"`
	CovPoints int            `json:"coverage_points,omitempty"`
	US        int64          `json:"us,omitempty"`
}

// IoctlResult is what IoctlSend found.
type IoctlResult struct {
	Device    string       `json:"device"` // the path that was opened
	Access    string       `json:"access,omitempty"`
	Calls     []IoctlCall  `json:"calls"`
	HungStack string       `json:"hung_stack,omitempty"`
	KernelLog []string     `json:"kernel_log,omitempty"`
	Coverage  *CovResult   `json:"coverage,omitempty"`
	Crash     *CrashReport `json:"crash,omitempty"`
	Notes     []string     `json:"notes,omitempty"`
}

// IoctlSend makes calls on a device, as a task with an IoctlResult.
func (m *Manager) IoctlSend(ctx context.Context, id string, o IoctlOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if o.TimeoutMS <= 0 {
		o.TimeoutMS = 10000
	}
	if o.MaxOut <= 0 {
		o.MaxOut = 1024
	}
	if err := o.Check(vm.OS == "windows"); err != nil {
		return nil, err
	}
	// All that is shown, as hexdumps, must fit in one answer.
	bufs := len(o.Calls)
	for _, c := range o.Calls {
		bufs += len(c.Pointers)
	}
	o.MaxOut = min(o.MaxOut, 512<<10/bufs)
	if o.Coverage {
		if o.Cov.KernelBuild == "" {
			o.Cov.KernelBuild = vm.Kernel
		}
		if err := m.checkCov(&o.Cov); err != nil {
			return nil, err
		}
	}
	o.Mark = make([]byte, devio.MarkSize)
	if _, err := rand.Read(o.Mark); err != nil {
		return nil, err
	}
	return m.StartTask(ctx, "ioctl_send", id, fmt.Sprintf("%d calls on %s", len(o.Calls), o.Device), func(ctx context.Context, t *TaskRun) (any, error) {
		return m.ioctlSend(ctx, vm, o, t)
	}), nil
}

func (m *Manager) ioctlSend(ctx context.Context, vm *VM, o IoctlOptions, t *TaskRun) (*IoctlResult, error) {
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	spec, err := json.Marshal(o.Spec)
	if err != nil {
		return nil, err
	}
	after := vm.Events.Last()
	limit := time.Duration(o.TimeoutMS)*time.Millisecond*time.Duration(len(o.Calls)) + time.Minute
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	type answer struct {
		r   *qga.ExecResult
		err error
	}
	// The kernel may crash before the agent has said that it started.
	done, crashed := make(chan answer, 1), make(chan struct{})
	go func() {
		pid, err := vm.QGA().Start(rctx, helper, []string{"ioctl"}, spec)
		if err != nil {
			done <- answer{nil, err}
			return
		}
		r, err := m.followExec(rctx, vm, pid, 0, t)
		if err == nil && !r.Exited {
			m.killExec(context.WithoutCancel(ctx), vm, pid)
		}
		done <- answer{r, err}
	}()
	go func() {
		if len(vm.Events.Wait(rctx, after, []string{events.ClassCrash})) > 0 {
			close(crashed)
		}
	}()
	var a answer
	got := false
	select {
	case a = <-done:
		got = true
		select { // it may show only now: a workqueue, a report being printed
		case <-crashed:
		case <-time.After(o.CrashWait):
		case <-ctx.Done():
		}
	case <-crashed:
		// After an oops, a WARNING or a KASAN report the guest may go on. A
		// Windows that crashed only writes its dump, and then restarts.
		for end := time.Now().Add(time.Duration(o.TimeoutMS)*time.Millisecond + 10*time.Second); !got && ctx.Err() == nil && time.Now().Before(end); {
			if vm.OS == "windows" || !vm.vcpusRun(ctx) {
				break
			}
			select {
			case a = <-done:
				got = true
			case <-time.After(time.Second):
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	seq := crashSince(vm, after, true)
	res := &IoctlResult{Device: o.Device}
	h := &devio.Result{}
	answered := got && a.err == nil && a.r.Exited && a.r.ExitCode != nil && *a.r.ExitCode == 0
	switch {
	case !answered && seq == 0 && got && a.err == nil && a.r.Exited:
		return nil, errors.New(strings.TrimSpace("the helper failed: " + a.r.Stderr + a.r.Stdout))
	case answered:
		if err := json.Unmarshal([]byte(a.r.Stdout), h); err != nil {
			return nil, fmt.Errorf("the helper's answer: %w", err)
		}
		if h.Error != "" && seq == 0 {
			if h.Stack != "" {
				h.Error += "; it is at\n" + h.Stack
			}
			return nil, errors.New(h.Error)
		}
	case seq == 0 && got && a.err != nil:
		return nil, a.err
	case seq == 0:
		return nil, fmt.Errorf("no answer from the guest within %s, and no crash: is it hung?", limit)
	}
	cancel()
	if h.Path != "" {
		res.Device = h.Path
	}
	res.Access, res.HungStack, res.KernelLog = h.Access, h.Stack, h.Log
	last, how := len(h.Calls), ""
	switch {
	case !answered:
		how = "crash"
		if last, err = m.findMark(ctx, vm, o.Mark); err != nil {
			last = -1
			res.Notes = append(res.Notes, "which call crashed the guest is not known: "+err.Error())
		} else {
			res.Notes = append(res.Notes, "the guest went down with the results of the calls: send those before the crash alone to see them")
		}
	case h.Hung:
		how = "hang"
		if h.Stuck {
			res.Notes = append(res.Notes, "the process that made the call cannot be killed: it is stuck in the kernel")
		}
	case h.Died != "":
		how = "error"
		if seq != 0 {
			how = "crash"
		}
		res.Notes = append(res.Notes, "the process that made the calls: "+h.Died)
	case seq != 0:
		res.Notes = append(res.Notes, "the kernel reported a problem but went on: all calls returned")
	}
	res.Calls = ioctlCalls(o.Calls, h.Calls, last, how, answered, vm.OS == "windows")
	if n := len(res.KernelLog); n >= 200 {
		res.Notes = append(res.Notes, "kernel_log has the first 200 lines")
	}
	if h.NoCov != "" {
		res.Notes = append(res.Notes, "no coverage: "+h.NoCov)
	} else if o.Coverage && answered && vm.vcpusRun(ctx) {
		t.Logf("resolving the coverage")
		res.Coverage = &CovResult{}
		m.resolveCov(ctx, vm, o.Cov, h.PCs, res.Coverage)
	}
	if seq != 0 {
		if res.Crash, err = m.CrashReport(ctx, vm.ID, CrashReportOptions{Seq: seq, ModuleBuilds: o.Modules, MaxBytes: 8 << 10}); err != nil {
			res.Notes = append(res.Notes, "crash_report: "+err.Error())
		}
	}
	return res, nil
}

// ioctlCalls joins the calls with their results. Call last ended as how
// says, when that is not empty; the ones after it were not made. Without an
// answer nothing is known of those before it but that they returned.
func ioctlCalls(calls []devio.Call, results []devio.CallResult, last int, how string, answered, windows bool) []IoctlCall {
	out := make([]IoctlCall, 0, len(calls))
	for i, c := range calls {
		x := IoctlCall{Call: i, Op: c.Op, Outcome: "not run"}
		if c.Op == devio.Ioctl {
			x.Code, x.Decoded = fmt.Sprintf("0x%x", c.Code), devio.Describe(c.Code, windows)
		}
		switch {
		case i < len(results):
			r := results[i]
			x.Outcome = "ok"
			if !r.OK {
				x.Outcome = "error"
			}
			x.Status, x.Message, x.Ret, x.US = r.Status, r.Message, r.Ret, r.US
			x.OutLen, x.Out, x.Truncated = r.OutLen, HexDump(0, r.Out), len(r.Out) < r.OutLen
			x.PastEnd, x.CovPoints = r.Past, r.Points
			for _, p := range r.Pointers {
				x.Pointers = append(x.Pointers, IoctlPointer{At: p.At, Len: p.Len, Dump: HexDump(0, p.Data), PastEnd: p.Past})
			}
		case !answered && last < 0:
			x.Outcome = "unknown"
		case i == last && how != "":
			x.Outcome = how
		case i < last:
			x.Outcome = "returned"
		}
		out = append(out, x)
	}
	return out
}

// findMark looks in the memory of a crashed guest for the call that was
// being made.
func (m *Manager) findMark(ctx context.Context, vm *VM, mark []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ram, err := vm.ramRanges(ctx)
	if err != nil {
		return 0, err
	}
	for _, r := range ram {
		for off := uint64(0); off < r.size; off += searchPiece {
			b, err := m.readPhys(ctx, vm, r.pa+off, int(min(r.size-off, searchPiece)))
			if err != nil {
				return 0, err
			}
			if i, ok := devio.FindMark(b, mark); ok {
				if i < 0 {
					return 0, errors.New("none was being made; the device was being opened or closed")
				}
				return i, nil
			}
		}
	}
	return 0, errors.New("its mark is not in the guest's memory")
}

// vcpusRun: the guest's vCPUs do, as far as QEMU says.
func (vm *VM) vcpusRun(ctx context.Context) bool {
	q, err := vm.QMP()
	if err != nil {
		return false
	}
	var st struct {
		Running bool `json:"running"`
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return q.Execute(ctx, "query-status", nil, &st) != nil || st.Running
}
