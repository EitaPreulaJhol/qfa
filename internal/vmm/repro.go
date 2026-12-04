package vmm

// repro_run: run a reproducer many times from the same VM state, in
// parallel clones, and report how often it crashes and with which
// signatures. Concurrency bugs are intermittent: "7 of 32 runs, two
// distinct crashes" says much more than one run.
//
// The source VM is forked into `parallel` clones (vm_fork: same RAM, CPU,
// devices and disk state). Each clone saves a snapshot right away and, for
// every run after its first, restores it, so all runs start from the same
// instant without paying for a new fork.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"qfa/internal/events"
)

// ReproOptions configures ReproRun.
type ReproOptions struct {
	Path         string // program in the guest
	Args         []string
	Runs         int           // total runs (1-64)
	Parallel     int           // clones (1-8)
	Timeout      time.Duration // per run: how long the command may take
	CrashWait    time.Duration // after the command, how long a crash may take to show
	ModuleBuilds []string      // for crash_report
	KeepCrashed  bool          // keep the first crashed clone (paused at the crash) for inspection
}

// ReproRun is one run's outcome.
type ReproRun struct {
	Run       int     `json:"run"`
	Clone     string  `json:"clone"`
	Outcome   string  `json:"outcome"` // crash | ok (exit 0) | failed (exit != 0) | timeout | error
	ExitCode  *int    `json:"exit_code,omitempty"`
	Signature string  `json:"signature,omitempty"`
	Seconds   float64 `json:"seconds"`
	Error     string  `json:"error,omitempty"`
	CrashSeq  int64   `json:"crash_seq,omitempty"` // the crash event (crash_report seq)
}

// ReproSignature groups the runs that crashed the same way.
type ReproSignature struct {
	Signature string       `json:"signature"`
	Title     string       `json:"title"`
	Count     int          `json:"count"`
	Runs      []int        `json:"runs"`
	Example   *CrashReport `json:"example"` // the first one, without the report text
}

// ReproResult summarizes ReproRun.
type ReproResult struct {
	Runs       int              `json:"runs"`
	Crashes    int              `json:"crashes"`
	CrashRate  float64          `json:"crash_rate"`
	Outcomes   map[string]int   `json:"outcomes"`
	Signatures []ReproSignature `json:"signatures,omitempty"`
	Results    []ReproRun       `json:"results"`
	KeptClone  string           `json:"kept_clone,omitempty"`
	Seconds    float64          `json:"seconds"`
	Notes      []string         `json:"notes,omitempty"`
}

const reproSnap = "repro-base"

// ReproRun runs the reproducer o.Runs times from VM id's current state.
func (m *Manager) ReproRun(ctx context.Context, id string, o ReproOptions) (*ReproResult, error) {
	src, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if src.RR != "" {
		return nil, errors.New("record/replay VMs cannot be forked")
	}
	if o.Path == "" {
		return nil, errors.New("no command")
	}
	o.Runs = min(max(o.Runs, 1), 64)
	o.Parallel = min(max(o.Parallel, 1), 8, o.Runs)
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	if o.CrashWait <= 0 {
		o.CrashWait = 5 * time.Second
	}
	start := time.Now()
	fr, err := m.Fork(ctx, id, ForkOptions{Count: o.Parallel, Start: true})
	if err != nil {
		return nil, fmt.Errorf("fork: %w", err)
	}
	res := &ReproResult{Runs: o.Runs, Outcomes: map[string]int{}}
	var (
		mu       sync.Mutex
		next     int
		kept     string
		reports  = map[string]*ReproSignature{}
		cleanups = map[string]bool{}
	)
	for _, c := range fr.Clones {
		cleanups[c] = true
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		for c := range cleanups {
			if c != kept {
				_ = m.Destroy(dctx, c)
			}
		}
	}()
	take := func() int {
		mu.Lock()
		defer mu.Unlock()
		if next >= o.Runs {
			return -1
		}
		next++
		return next
	}
	var wg sync.WaitGroup
	for _, clone := range fr.Clones {
		wg.Add(1)
		go func(clone string) {
			defer wg.Done()
			if _, err := m.SaveSnapshot(ctx, clone, reproSnap, true); err != nil {
				mu.Lock()
				res.Notes = append(res.Notes, fmt.Sprintf("clone %s: snapshot: %v (its runs go to the other clones)", clone, err))
				mu.Unlock()
				return
			}
			first := true
			for n := take(); n > 0; n = take() {
				if ctx.Err() != nil {
					return
				}
				if !first {
					if _, err := m.LoadSnapshot(ctx, clone, reproSnap); err != nil {
						mu.Lock()
						res.Results = append(res.Results, ReproRun{Run: n, Clone: clone, Outcome: "error", Error: "restore: " + err.Error()})
						mu.Unlock()
						return
					}
					if vm, err := m.Get(clone); err == nil {
						vm.QGA().Close() // the guest agent's state went back with the snapshot
					}
				}
				first = false
				run := m.ReproOnce(ctx, clone, n, o)
				var rep *CrashReport
				if run.Outcome == "crash" {
					rep, _ = m.CrashReport(ctx, clone, CrashReportOptions{Seq: run.CrashSeq, ModuleBuilds: o.ModuleBuilds, MaxBytes: 4096})
				}
				mu.Lock()
				if rep != nil {
					run.Signature = rep.Signature
					g := reports[rep.Signature]
					if g == nil {
						ex := *rep
						ex.Report, ex.Seen = "", nil
						g = &ReproSignature{Signature: rep.Signature, Title: rep.Title, Example: &ex}
						reports[rep.Signature] = g
					}
					g.Count++
					g.Runs = append(g.Runs, n)
				}
				res.Results = append(res.Results, run)
				keep := run.Outcome == "crash" && o.KeepCrashed && kept == ""
				if keep {
					kept = clone
				}
				mu.Unlock()
				if keep {
					return // left paused at its crash; the other clones go on
				}
			}
		}(clone)
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	sort.Slice(res.Results, func(i, j int) bool { return res.Results[i].Run < res.Results[j].Run })
	for _, r := range res.Results {
		res.Outcomes[r.Outcome]++
	}
	res.Crashes = res.Outcomes["crash"]
	done := len(res.Results)
	if done < o.Runs {
		res.Notes = append(res.Notes, fmt.Sprintf("only %d of %d runs ran", done, o.Runs))
		res.Runs = done
	}
	if done > 0 {
		res.CrashRate = float64(res.Crashes) / float64(done)
	}
	for _, g := range reports {
		res.Signatures = append(res.Signatures, *g)
	}
	sort.Slice(res.Signatures, func(i, j int) bool { return res.Signatures[i].Count > res.Signatures[j].Count })
	res.KeptClone = kept
	if kept != "" {
		res.Notes = append(res.Notes, "clone "+kept+" is kept, paused at its crash: inspect it (crash_report, linux_dump, kd_dump), then vm_destroy it")
	}
	res.Seconds = time.Since(start).Seconds()
	return res, nil
}

// ReproOnce runs the command once in VM clone and classifies the outcome. A
// crash usually means the command never returns, so the crash event and
// the command race.
func (m *Manager) ReproOnce(ctx context.Context, clone string, n int, o ReproOptions) ReproRun {
	run := ReproRun{Run: n, Clone: clone}
	t0 := time.Now()
	defer func() { run.Seconds = time.Since(t0).Seconds() }()
	vm, err := m.Get(clone)
	if err != nil {
		run.Outcome, run.Error = "error", err.Error()
		return run
	}
	after := vm.Events.Last()
	rctx, cancel := context.WithTimeout(ctx, o.Timeout+o.CrashWait)
	defer cancel()
	type execDone struct {
		code     *int
		err      error
		timedOut bool
	}
	done := make(chan execDone, 1)
	go func() {
		ectx, ecancel := context.WithTimeout(rctx, o.Timeout)
		defer ecancel()
		r, err := vm.QGA().Exec(ectx, o.Path, o.Args, nil, 4096)
		if err != nil {
			done <- execDone{err: err, timedOut: ectx.Err() != nil}
			return
		}
		done <- execDone{code: r.ExitCode}
	}()
	crashed := make(chan struct{})
	go func() {
		if evs := vm.Events.Wait(rctx, after, []string{events.ClassCrash}); len(evs) > 0 {
			run.CrashSeq = evs[0].Seq
			close(crashed)
		}
	}()
	select {
	case <-crashed:
		run.Outcome = "crash"
		return run
	case d := <-done:
		if d.err != nil && !d.timedOut {
			// The agent went away: often the guest is going down. Give
			// the crash its chance.
			run.Error = d.err.Error()
		}
		// The command finished (or the agent failed): a crash may still be
		// on its way (an oops in a workqueue, a delayed WARN).
		wctx, wcancel := context.WithTimeout(ctx, o.CrashWait)
		defer wcancel()
		select {
		case <-crashed:
			run.Outcome, run.Error = "crash", ""
			return run
		case <-wctx.Done():
		}
		switch {
		case d.timedOut:
			run.Outcome = "timeout"
		case d.err != nil:
			run.Outcome = "error"
		case d.code != nil && *d.code == 0:
			run.Outcome, run.ExitCode = "ok", d.code
		default:
			run.Outcome, run.ExitCode = "failed", d.code
		}
		return run
	case <-rctx.Done():
		run.Outcome = "timeout"
		return run
	}
}
