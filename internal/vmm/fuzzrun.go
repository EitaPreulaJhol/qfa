package vmm

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"qfa/internal/events"
	"qfa/internal/fuzz"
)

// fuzz_run: snapshot fuzzing of a Linux kernel or driver. Clones of the VM
// run qfa's helper, which mutates inputs and feeds them to a command or a
// device, keeping those that reach new code (KCOV). A crash is reported,
// its input taken out of the dead guest's memory, and the clone goes back
// to its snapshot.

// FuzzOptions configures Fuzz.
type FuzzOptions struct {
	Config     fuzz.Config // Cover, Seconds, Seed and Replay are set here
	Cover      string      // regexp on "function [module]": whose coverage counts
	Seeds      [][]byte
	Corpus     string // artifact of an earlier run to go on from
	Duration   time.Duration
	Parallel   int
	MaxCrashes int  // stop after this many different ones
	Collect    bool // crash_collect each different one
	Memory     bool // with the memory dump
	Modules    []string
	Note       string
}

// FuzzCrash is a way the kernel crashed.
type FuzzCrash struct {
	Signature    string     `json:"signature"`
	Title        string     `json:"title"`
	Count        int        `json:"count"`
	Reproducible bool       `json:"reproducible"` // its input alone, on a fresh snapshot, does it again
	Input        *Artifact  `json:"input,omitempty"`
	Calls        []string   `json:"calls,omitempty"` // a device's input, spelled out
	Report       string     `json:"report,omitempty"`
	Artifacts    []Artifact `json:"artifacts,omitempty"`
	AfterS       float64    `json:"after_s"`
}

// FuzzResult is the result of a fuzz task.
type FuzzResult struct {
	Execs     uint64       `json:"execs"`
	PerSecond float64      `json:"execs_per_s"`
	Timeouts  uint64       `json:"timeouts,omitempty"`
	Coverage  bool         `json:"coverage"` // guided by KCOV
	Edges     uint64       `json:"edges"`
	Inputs    int          `json:"corpus_inputs"`
	Crashes   []*FuzzCrash `json:"crashes"`
	Corpus    *Artifact    `json:"corpus,omitempty"` // artifact_id of a next run
	DurationS float64      `json:"duration_s"`
	Notes     []string     `json:"notes,omitempty"`
}

const (
	fuzzDir      = "/run/qfa-fuzz"
	fuzzCover    = "/run/qfa-cover"
	fuzzSnap     = "fuzz-base"
	fuzzHang     = "guest hang"
	fuzzStall    = 20 * time.Second // on top of an input's timeout
	fuzzMaxKept  = 20000
	fuzzFailures = 5 // rounds in a row that got nowhere
)

type fuzzRun struct {
	m     *Manager
	src   *VM
	o     FuzzOptions
	t     *TaskRun
	start time.Time
	stop  context.CancelFunc

	mu      sync.Mutex
	corpus  [][]byte
	have    map[string]bool // corpus, and inputs that crash: not again
	res     *FuzzResult
	noted   map[string]bool
	crashes map[string]*FuzzCrash
}

// Fuzz runs a fuzzer as a task with a FuzzResult.
func (m *Manager) Fuzz(ctx context.Context, id string, o FuzzOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	c := &o.Config
	switch {
	case vm.OS == "windows":
		return nil, errors.New("fuzz_run is for Linux guests")
	case vm.RR != "":
		return nil, errors.New("record/replay VMs cannot be forked")
	case (c.Device == "") == (len(c.Command) == 0):
		return nil, errors.New("give command or device")
	case c.Device != "" && !path.IsAbs(c.Device):
		return nil, errors.New("device: an absolute path")
	case c.Device == "" && len(c.Ioctls) > 0:
		return nil, errors.New("ioctls go with device")
	case len(c.Ioctls) > 100:
		return nil, errors.New("at most 100 ioctls")
	case c.MaxLen < 1 || c.MaxLen > fuzz.MaxInput:
		return nil, fmt.Errorf("max_len: 1 to %d", fuzz.MaxInput)
	}
	if o.Cover != "" {
		if _, err := regexp.Compile(o.Cover); err != nil {
			return nil, fmt.Errorf("cover: %w", err)
		}
		c.Cover = fuzzCover
	}
	f := &fuzzRun{m: m, src: vm, o: o, have: map[string]bool{}, noted: map[string]bool{}, crashes: map[string]*FuzzCrash{}, res: &FuzzResult{Crashes: []*FuzzCrash{}}}
	add := func(in []byte) {
		if !f.have[string(in)] && len(in) <= c.MaxLen {
			f.have[string(in)] = true
			f.corpus = append(f.corpus, in)
		}
	}
	if o.Corpus != "" {
		a, err := m.Artifact(o.Corpus)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(a.Path)
		if err != nil {
			return nil, err
		}
		list := [][]byte{b} // one input, such as a crash's
		if a.Kind == "corpus" {
			if list, err = fuzz.Records(b); err != nil {
				return nil, err
			}
		}
		for _, in := range list {
			add(in)
		}
	}
	for _, s := range o.Seeds {
		if c.Device != "" { // written to the device
			s = fuzz.EncodeOps([]fuzz.Op{{Call: byte(len(c.Ioctls)), Data: s}})
		}
		add(s)
	}
	if len(f.corpus) == 0 && c.Device != "" {
		for i := range len(c.Ioctls) + 1 {
			add(fuzz.EncodeOps([]fuzz.Op{{Call: byte(i), Data: make([]byte, min(64, c.MaxLen-3))}}))
		}
	}
	what := c.Device
	if what == "" {
		what = c.Command[0]
	}
	return m.StartTask(ctx, "fuzz_run", id, "Fuzz "+what, func(ctx context.Context, t *TaskRun) (any, error) {
		f.t = t
		return f.run(ctx)
	}), nil
}

func (f *fuzzRun) run(ctx context.Context) (*FuzzResult, error) {
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := f.src.QGA().Ping(pctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("the VM's guest agent does not answer (still booting?): %w", err)
	}
	names := make([]string, f.o.Parallel)
	for i := range names {
		names[i] = fmt.Sprintf("%s-fuzz%d", firstNonEmpty(f.src.Name, f.src.ID), i+1)
	}
	// The clones hold the source's state: they and the VM may differ from
	// here on.
	fr, err := f.m.Fork(ctx, f.src.ID, ForkOptions{Count: f.o.Parallel, Names: names, Start: true})
	if fr != nil {
		defer func() {
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			for _, c := range fr.Clones {
				if err := f.m.Destroy(dctx, c); err != nil {
					f.t.Logf("clone %s stays: %v", c, err)
				}
			}
		}()
	}
	if err != nil {
		return nil, fmt.Errorf("fork: %w", err)
	}
	errs := make([]error, len(fr.Clones))
	var wg sync.WaitGroup
	each := func(fn func(vm *VM) error) {
		for i, c := range fr.Clones {
			if errs[i] != nil {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				vm, err := f.m.Get(c)
				if err == nil {
					err = fn(vm)
				}
				if errs[i] = err; err != nil {
					f.t.Logf("clone %s: %v", c, err)
				}
			}()
		}
		wg.Wait()
	}
	each(func(vm *VM) error {
		if err := f.m.waitAgent(ctx, vm, 2*time.Minute); err != nil {
			return err
		}
		helper, err := pushHelper(ctx, vm)
		if err != nil {
			return err
		}
		if f.o.Cover != "" {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			defer cancel()
			if err := guestOK(vm.QGA().Exec(cctx, helper, []string{"cover", f.o.Cover, fuzzCover}, nil, 4096)); err != nil {
				return err
			}
		}
		_, err = f.m.SaveSnapshot(ctx, vm.ID, fuzzSnap, true)
		return err
	})
	f.start = time.Now()
	wctx, stop := context.WithTimeout(ctx, f.o.Duration)
	defer stop()
	f.stop = stop
	f.t.Logf("fuzzing in %d clones", len(fr.Clones))
	each(func(vm *VM) error { return f.worker(ctx, wctx, vm) })
	// A cancelled run keeps what it found.
	res := f.res
	res.DurationS = time.Since(f.start).Seconds()
	res.PerSecond = float64(res.Execs) / max(res.DurationS, 1)
	res.Inputs = len(f.corpus)
	if len(f.corpus) > 0 {
		var b []byte
		for _, in := range f.corpus {
			b = fuzz.AppendRecord(b, in)
		}
		a, err := f.store("corpus", "corpus.bin", fmt.Sprintf("fuzz_run: %d inputs", len(f.corpus)), b)
		if err != nil {
			return res, err
		}
		res.Corpus = a
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	if err := errors.Join(errs...); err != nil {
		if !slices.Contains(errs, nil) {
			return res, err
		}
		f.note("not every clone lasted: " + err.Error())
	}
	return res, nil
}

func (f *fuzzRun) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.noted[s] {
		f.noted[s] = true
		f.res.Notes = append(f.res.Notes, s)
	}
}

func (f *fuzzRun) store(kind, name, source string, b []byte) (*Artifact, error) {
	return f.m.collect(f.src, Artifact{Kind: kind, Name: name, Source: source, Note: f.o.Note}, func(file string, a *Artifact) error {
		out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer out.Close()
		w := newHashWriter(out)
		if _, err := w.Write(b); err != nil {
			return err
		}
		a.SHA256 = w.sum()
		return out.Close()
	})
}

// worker fuzzes in one clone until wctx ends.
func (f *fuzzRun) worker(ctx, wctx context.Context, vm *VM) error {
	failed := 0
	for n := 0; wctx.Err() == nil; n++ {
		if n > 0 {
			if err := f.restore(wctx, vm); err != nil {
				return ignoreEnd(wctx, err)
			}
		}
		left := time.Until(f.start.Add(f.o.Duration))
		cfg := f.o.Config
		// Every round begins at the snapshot, with what all clones found.
		cfg.Seconds, cfg.Seed = max(int(min(left, 2*time.Minute).Seconds()), 1), rand.Uint64()
		f.mu.Lock()
		corpus := slices.Clone(f.corpus)
		f.mu.Unlock()
		r, err := f.round(wctx, vm, cfg, corpus)
		if wctx.Err() != nil && (r == nil || !r.crashed) {
			return nil
		}
		if err == nil && r.crashed {
			err = f.crash(ctx, wctx, vm, r)
		}
		switch {
		case err == nil:
			failed = 0
			continue
		case wctx.Err() != nil:
			return nil
		}
		var fatal *fuzzError
		if failed++; errors.As(err, &fatal) || failed >= fuzzFailures {
			return err
		}
		f.t.Logf("clone %s: %v; trying again", vm.ID, err)
	}
	return nil
}

func ignoreEnd(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// fuzzError is the helper's: trying again does not help.
type fuzzError struct{ msg string }

func (e *fuzzError) Error() string { return e.msg }

func (f *fuzzRun) restore(ctx context.Context, vm *VM) error {
	if _, err := f.m.LoadSnapshot(ctx, vm.ID, fuzzSnap); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	vm.QGA().Close() // the guest agent's state went back with the snapshot
	return f.m.waitAgent(ctx, vm, time.Minute)
}

// round is one run of the helper, from the snapshot to its end or a crash.
type round struct {
	crashed bool
	hang    bool
	seq     int64 // of the crash event
	input   []byte
}

func (f *fuzzRun) round(ctx context.Context, vm *VM, cfg fuzz.Config, corpus [][]byte) (*round, error) {
	g := vm.QGA()
	seq := vm.Events.Last()
	var cb []byte
	for _, in := range corpus {
		cb = fuzz.AppendRecord(cb, in)
	}
	conf, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if err := guestOK(g.Exec(ctx, "/bin/sh", []string{"-c", `rm -rf "$1" && mkdir -m 700 "$1"`, "sh", fuzzDir}, nil, 4096)); err != nil {
		return nil, err
	}
	if err := g.WriteFile(ctx, fuzzDir+"/corpus", cb); err != nil {
		return nil, err
	}
	if err := g.WriteFile(ctx, fuzzDir+"/config.json", conf); err != nil {
		return nil, err
	}
	helper, err := pushHelper(ctx, vm)
	if err != nil {
		return nil, err
	}
	pid, err := g.Start(ctx, helper, []string{"fuzz", fuzzDir}, nil)
	if err != nil {
		return nil, err
	}
	exited := func() error {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		r, err := g.ExecStatus(sctx, pid, 4096)
		if err != nil || !r.Exited {
			return nil
		}
		if s := strings.TrimSpace(r.Stderr); s != "" {
			return &fuzzError{s}
		}
		return errors.New("the fuzzer was killed (out of memory?)")
	}
	var ready fuzz.Ready
	for end := time.Now().Add(time.Minute); ; {
		if b, _, err := g.ReadFile(ctx, fuzzDir+"/ready.json", 0, 1<<20); err == nil && json.Unmarshal(b, &ready) == nil {
			break
		}
		if err := exited(); err != nil {
			return nil, err
		}
		if time.Now().After(end) {
			return nil, errors.New("the fuzzer did not start within a minute")
		}
		if err := sleep(ctx, 200*time.Millisecond); err != nil {
			return nil, err
		}
	}
	if len(ready.Pages) != fuzz.SharedLen/fuzz.PageSize {
		return nil, errors.New("the fuzzer did not say where its memory is")
	}
	if !cfg.Replay {
		f.mu.Lock()
		f.res.Coverage = ready.KCOV
		f.mu.Unlock()
		if ready.Why != "" {
			f.note("not guided by coverage: " + ready.Why)
		}
	}

	// It begins once told to: from then on the guest may die at any time,
	// also before it answers this. One call, with nothing to close after it.
	gctx, gcancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = g.Start(gctx, "/bin/sh", []string{"-c", ": > " + fuzzDir + "/go"}, nil)
	gone := gctx.Err() != nil || crashSince(vm, seq, true) > 0
	gcancel()
	if err != nil && !gone {
		return nil, err
	}

	mem := &guestPages{m: f.m, vm: vm, pages: ready.Pages}
	stall := time.Duration(cfg.TimeoutMS)*time.Millisecond + fuzzStall
	var last [fuzz.HWords]uint64
	moved, checked, logged := time.Now(), time.Now(), 0
	// look reads the progress and the new inputs; false: the memory is not
	// the helper's any more.
	look := func(ctx context.Context) (bool, error) {
		b, err := mem.read(ctx, 0, fuzz.HWords*8)
		if err != nil {
			return false, err
		}
		var h [fuzz.HWords]uint64
		for i := range h {
			h[i] = binary.LittleEndian.Uint64(b[i*8:])
		}
		if h[fuzz.HMagic] != fuzz.Magic || h[fuzz.HInputLen] > fuzz.MaxInput || h[fuzz.HLogLen] > fuzz.LogSize {
			return false, nil
		}
		if n := int(h[fuzz.HLogLen]); n > logged {
			b, err := mem.read(ctx, fuzz.LogOff+logged, n-logged)
			if err != nil {
				return true, err
			}
			list, err := fuzz.Records(b)
			if err != nil {
				return true, err
			}
			logged = n
			f.found(list)
		}
		if h != last {
			if h[fuzz.HExecs] != last[fuzz.HExecs] {
				moved = time.Now()
			}
			if !cfg.Replay {
				f.progress(h, last)
			}
			last = h
		}
		return true, nil
	}
	input := func(ctx context.Context) []byte {
		b, err := mem.read(ctx, fuzz.InputOff, int(last[fuzz.HInputLen]))
		if err != nil {
			return nil
		}
		return b
	}
	for {
		if seq := crashSince(vm, seq, cfg.Warnings); seq > 0 {
			// It is dead or dying: read what it left, also past the end.
			dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			r := &round{crashed: true, seq: seq}
			if ok, _ := look(dctx); ok {
				r.input = input(dctx)
			}
			return r, nil
		}
		ok, err := look(ctx)
		if err != nil {
			return nil, err
		}
		switch {
		case ok && last[fuzz.HState] == fuzz.Done:
			// Something asynchronous may still go wrong.
			if err := sleep(ctx, time.Second); err != nil {
				return nil, err
			}
			if crashSince(vm, seq, cfg.Warnings) > 0 {
				continue
			}
			sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			for sctx.Err() == nil {
				var fe *fuzzError
				if err := exited(); errors.As(err, &fe) {
					return nil, err
				} else if err != nil || cfg.Replay {
					break
				}
				_ = sleep(sctx, 500*time.Millisecond)
			}
			return &round{}, nil
		case !ok || time.Since(checked) > 15*time.Second && time.Since(moved) > 5*time.Second:
			// Not running, or slow to: a crash's event may be on its way.
			checked = time.Now()
			if err := exited(); err != nil {
				_ = sleep(ctx, 2*time.Second)
				if crashSince(vm, seq, cfg.Warnings) > 0 {
					continue
				}
				return nil, err
			}
		}
		if time.Since(moved) > stall {
			return &round{crashed: true, hang: true, input: input(ctx)}, nil
		}
		if err := sleep(ctx, 400*time.Millisecond); err != nil {
			return nil, err
		}
	}
}

// crashSince is the first crash event after seq (0: none).
func crashSince(vm *VM, seq int64, warnings bool) int64 {
	for _, e := range vm.Events.Since(seq, []string{events.ClassCrash}) {
		if warnings || e.Type != "warning" {
			return e.Seq
		}
	}
	return 0
}

func (f *fuzzRun) found(list [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, in := range list {
		if !f.have[string(in)] && len(f.corpus) < fuzzMaxKept {
			f.have[string(in)] = true
			f.corpus = append(f.corpus, in)
		}
	}
}

func (f *fuzzRun) progress(h, last [fuzz.HWords]uint64) {
	f.mu.Lock()
	r := f.res
	r.Execs += h[fuzz.HExecs] - last[fuzz.HExecs]
	r.Timeouts += h[fuzz.HTimeouts] - last[fuzz.HTimeouts]
	r.Edges = max(r.Edges, h[fuzz.HEdges])
	f.mu.Unlock()
	f.t.SetProgress(min(time.Since(f.start).Seconds()/f.o.Duration.Seconds(), 0.99))
}

// crash records how a round crashed. A crash not seen before is run again,
// alone on a fresh snapshot.
func (f *fuzzRun) crash(ctx, wctx context.Context, vm *VM, r *round) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	c := &FuzzCrash{Signature: fuzzHang, Title: fuzzHang, AfterS: time.Since(f.start).Seconds()}
	if !r.hang {
		_ = sleep(cctx, 2*time.Second) // the report goes on for a moment
		rep, err := f.m.CrashReport(cctx, vm.ID, CrashReportOptions{Seq: r.seq, ModuleBuilds: f.o.Modules, MaxBytes: 16 << 10})
		if err != nil {
			return fmt.Errorf("crash_report: %w", err)
		}
		c.Signature, c.Title, c.Report = firstNonEmpty(rep.Signature, rep.Title), rep.Title, rep.Report
	}
	f.mu.Lock()
	// Whatever becomes of it, this input would only crash the next round.
	f.have[string(r.input)] = true
	f.corpus = slices.DeleteFunc(f.corpus, func(in []byte) bool { return r.input != nil && string(in) == string(r.input) })
	if old := f.crashes[c.Signature]; old != nil {
		old.Count++
		f.mu.Unlock()
		return nil
	}
	c.Count = 1
	f.crashes[c.Signature] = c
	f.res.Crashes = append(f.res.Crashes, c)
	n := len(f.res.Crashes)
	f.mu.Unlock()
	f.t.Logf("crash %d after %.0f s: %s", n, c.AfterS, c.Title)
	f.src.Events.Publish(events.Event{Class: events.ClassInfo, Type: "fuzz_crash", Source: "qfa", Detail: c.Title, Data: map[string]any{"task": f.t.ID, "clone": vm.ID}})
	defer func() {
		if n >= f.o.MaxCrashes {
			f.t.Logf("max_crashes reached")
			f.stop()
		}
	}()

	if f.o.Collect && !r.hang {
		run := &RuleRun{}
		task, err := f.m.CrashCollect(cctx, vm.ID, CrashCollectOptions{Seq: r.seq, Memory: f.o.Memory, ModuleBuilds: f.o.Modules, Note: f.o.Note})
		if _, err = f.m.ruleCollect(cctx, task, err, run); err != nil {
			f.note("crash_collect: " + err.Error())
		}
		c.Artifacts = run.Artifacts
	}
	if r.input == nil {
		f.note("the input of a crash was lost: " + c.Title)
		return nil
	}
	if f.o.Config.Device != "" {
		c.Calls = fuzz.Describe(r.input, f.o.Config.Ioctls)
	}
	a, err := f.store("fuzz-input", fmt.Sprintf("crash-%d.bin", n), c.Title, r.input)
	if err != nil {
		return err
	}
	c.Input = a
	if err := f.restore(cctx, vm); err != nil {
		return err
	}
	cfg := f.o.Config
	cfg.Replay, cfg.Seconds = true, 60
	again, err := f.round(cctx, vm, cfg, [][]byte{r.input})
	if err != nil {
		f.t.Logf("run again: %v", err)
		return nil
	}
	if again.crashed && !again.hang {
		_ = sleep(cctx, 2*time.Second)
	}
	c.Reproducible = again.crashed && again.hang == r.hang
	return nil
}

// guestPages reads the helper's memory by its physical pages.
type guestPages struct {
	m     *Manager
	vm    *VM
	pages []uint64
}

func (g *guestPages) read(ctx context.Context, off, n int) ([]byte, error) {
	var out []byte
	for _, r := range pageRuns(g.pages, off, n) {
		_, b, err := g.m.ReadMemory(ctx, g.vm.ID, fmt.Sprintf("0x%x", r.addr), r.n, true, 0)
		if err != nil {
			return nil, err
		}
		if len(b) != r.n {
			return nil, errors.New("short read of guest memory")
		}
		out = append(out, b...)
	}
	return out, nil
}

type pageRun struct {
	addr uint64
	n    int
}

// pageRuns is where bytes off to off+n of the pages are, neighbours joined.
func pageRuns(pages []uint64, off, n int) []pageRun {
	var out []pageRun
	for n > 0 {
		in := off % fuzz.PageSize
		k := min(fuzz.PageSize-in, n)
		a := pages[off/fuzz.PageSize] + uint64(in)
		if l := len(out) - 1; l >= 0 && out[l].addr+uint64(out[l].n) == a && out[l].n+k <= 1<<20 {
			out[l].n += k
		} else {
			out = append(out, pageRun{a, k})
		}
		off, n = off+k, n-k
	}
	return out
}
