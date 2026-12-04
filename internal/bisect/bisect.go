// Package bisect finds the kernel commit that introduced a bug: it checks
// out the commit halfway between a good and a bad one, builds it, boots it
// in a disposable VM, runs a test there, and narrows the range by the
// verdict, like "git bisect run", with qfa's builds and VMs.
//
// The user's repository is only read: commits are checked out into qfa's
// own work tree ($QFA_ROOT/bisect/<id>/src) through a separate index, two
// trees at a time (git read-tree -m -u), so only changed files are
// rewritten and the kernel builds incrementally in one object directory.
package bisect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"qfa/internal/build"
	"qfa/internal/events"
	"qfa/internal/vmm"
)

// Options describes a bisection.
type Options struct {
	Src       string   // git work tree of the kernel, in a workspace
	Good      []string // revisions known good
	Bad       string   // revision known bad
	Preset    string
	Config    []string
	ModuleSrc string // optional out-of-tree module rebuilt for every kernel; its .ko files go to /root
	Test      string // shell command in the guest: exit 0 good, 125 skip, other bad; a crash is bad
	Runs      int    // times the test runs per commit (all must pass for good)
	Image     string
	Append    string
	RAM       string
	CPUs      int
	WaitFor   string // serial regex meaning "booted"
	BootWait  time.Duration
	TestWait  time.Duration
	// HangIsGood: a test still running at TestWait counts as good instead
	// of bad.
	HangIsGood bool
}

// Commit identifies a commit.
type Commit struct {
	Hash    string    `json:"hash"`
	Subject string    `json:"subject"`
	Author  string    `json:"author,omitempty"`
	Date    time.Time `json:"date,omitempty"`
}

// Step is one tested commit.
type Step struct {
	Commit
	Verdict   string  `json:"verdict"` // good | bad | skip
	Reason    string  `json:"reason"`
	Build     string  `json:"kernel_build,omitempty"`
	Signature string  `json:"crash_signature,omitempty"`
	Seconds   float64 `json:"seconds"`
}

// Status is a bisection's progress.
type Status struct {
	ID         string     `json:"bisect_id"`
	State      string     `json:"state"` // running | found | inconclusive | failed | canceled
	Src        string     `json:"src"`
	Good       []string   `json:"good"`
	Bad        string     `json:"bad"`
	Test       string     `json:"test"`
	Remaining  int        `json:"remaining_commits"`
	StepsLeft  int        `json:"steps_left_estimate"`
	Current    string     `json:"current,omitempty"` // what the running step is doing
	Steps      []Step     `json:"steps"`
	Culprit    *Commit    `json:"first_bad_commit,omitempty"`
	Candidates []Commit   `json:"candidates,omitempty"` // inconclusive: the culprit is one of these (skipped commits)
	Message    string     `json:"message,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Bisector runs bisections.
type Bisector struct {
	root string
	bld  *build.Builder
	mgr  *vmm.Manager
	log  *slog.Logger

	mu   sync.Mutex
	runs map[string]*run
}

type run struct {
	mu     sync.Mutex
	st     Status
	cancel context.CancelFunc
	done   chan struct{}
}

// New returns a Bisector and loads finished bisections from disk.
func New(root string, bld *build.Builder, mgr *vmm.Manager, log *slog.Logger) *Bisector {
	b := &Bisector{root: root, bld: bld, mgr: mgr, log: log, runs: map[string]*run{}}
	files, _ := filepath.Glob(filepath.Join(root, "bisect", "*", "status.json"))
	for _, f := range files {
		var st Status
		if raw, err := os.ReadFile(f); err == nil && json.Unmarshal(raw, &st) == nil {
			if st.State == "running" {
				now := time.Now().UTC()
				st.State, st.Message, st.FinishedAt, st.Current = "failed", "qfa-server restarted during the bisection", &now, ""
			}
			r := &run{st: st, done: make(chan struct{})}
			close(r.done)
			b.runs[st.ID] = r
		}
	}
	return b
}

var revRe = regexp.MustCompile(`^[A-Za-z0-9_./~^@{}-]{1,200}$`)

// Start validates the options and starts the bisection in the background.
func (b *Bisector) Start(ctx context.Context, o Options) (*Status, error) {
	src, err := b.bld.CheckSrc(o.Src)
	if err != nil {
		return nil, err
	}
	o.Src = src
	if o.ModuleSrc != "" {
		if o.ModuleSrc, err = b.bld.CheckSrc(o.ModuleSrc); err != nil {
			return nil, err
		}
	}
	if o.Test == "" {
		return nil, errors.New("test: the command that tells good from bad")
	}
	if len(o.Good) == 0 || o.Bad == "" {
		return nil, errors.New("give good (one or more revisions) and bad")
	}
	for _, r := range append(append([]string{}, o.Good...), o.Bad) {
		if !revRe.MatchString(r) {
			return nil, fmt.Errorf("invalid revision %q", r)
		}
	}
	b.mu.Lock()
	for _, r := range b.runs {
		r.mu.Lock()
		busy := r.st.State == "running" && r.st.Src == src
		r.mu.Unlock()
		if busy {
			b.mu.Unlock()
			return nil, fmt.Errorf("bisection %s is already running on %s", r.st.ID, src)
		}
	}
	b.mu.Unlock()

	id := newID()
	dir := filepath.Join(b.root, "bisect", id)
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		return nil, err
	}
	// Resolve the revisions now, so mistakes fail the call.
	out, code, err := b.bld.Git(ctx, src, dir, `set -e
cd "$REPO"
for r in `+shellWords(append([]string{o.Bad}, o.Good...))+`; do git rev-parse --verify --quiet "$r^{commit}" || { echo "BADREV $r"; exit 3; }; done
for g in `+shellWords(o.Good)+`; do git merge-base --is-ancestor "$g" `+shellQuote(o.Bad)+` || { echo "NOTANCESTOR $g"; exit 4; }; done`)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if code != 0 {
		_ = os.RemoveAll(dir)
		switch {
		case strings.Contains(out, "BADREV"):
			return nil, fmt.Errorf("unknown revision: %s", lastLine(out))
		case strings.Contains(out, "NOTANCESTOR"):
			return nil, fmt.Errorf("good revision is not an ancestor of bad: %s", lastLine(out))
		}
		return nil, fmt.Errorf("git: %s", strings.TrimSpace(out))
	}
	hashes := hashLines(out)
	if len(hashes) != len(o.Good)+1 {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("git rev-parse: %s", strings.TrimSpace(out))
	}
	o.Bad, o.Good = hashes[0], hashes[1:]

	if o.Runs <= 0 {
		o.Runs = 1
	}
	if o.Image == "" {
		o.Image = "debian12-dbg"
	}
	if o.WaitFor == "" {
		o.WaitFor = `:~# $`
	}
	if o.BootWait <= 0 {
		o.BootWait = 3 * time.Minute
	}
	if o.TestWait <= 0 {
		o.TestWait = 2 * time.Minute
	}
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	r := &run{cancel: cancel, done: make(chan struct{}), st: Status{ID: id, State: "running", Src: src, Good: o.Good, Bad: o.Bad,
		Test: o.Test, Steps: []Step{}, StartedAt: time.Now().UTC()}}
	b.mu.Lock()
	b.runs[id] = r
	b.mu.Unlock()
	b.save(r)
	go b.loop(rctx, r, dir, o)
	return b.Get(id)
}

// Get returns a bisection's status.
func (b *Bisector) Get(id string) (*Status, error) {
	b.mu.Lock()
	r, ok := b.runs[id]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no bisection %q", id)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.st
	st.Steps = append([]Step(nil), r.st.Steps...)
	return &st, nil
}

// Wait waits up to d for the bisection to end (or ctx).
func (b *Bisector) Wait(ctx context.Context, id string, d time.Duration) (*Status, error) {
	b.mu.Lock()
	r, ok := b.runs[id]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no bisection %q", id)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-r.done:
	case <-t.C:
	case <-ctx.Done():
	}
	return b.Get(id)
}

// Cancel stops a running bisection (its current VM is destroyed).
func (b *Bisector) Cancel(id string) error {
	b.mu.Lock()
	r, ok := b.runs[id]
	b.mu.Unlock()
	if !ok {
		return fmt.Errorf("no bisection %q", id)
	}
	if r.cancel != nil {
		r.cancel()
	}
	return nil
}

// List returns all bisections, newest first.
func (b *Bisector) List() []Status {
	b.mu.Lock()
	ids := make([]string, 0, len(b.runs))
	for id := range b.runs {
		ids = append(ids, id)
	}
	b.mu.Unlock()
	var out []Status
	for _, id := range ids {
		if st, err := b.Get(id); err == nil {
			st.Steps = nil
			out = append(out, *st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out
}

func (b *Bisector) save(r *run) {
	r.mu.Lock()
	raw, _ := json.MarshalIndent(r.st, "", "  ")
	id := r.st.ID
	r.mu.Unlock()
	_ = os.WriteFile(filepath.Join(b.root, "bisect", id, "status.json"), raw, 0o644)
}

func (b *Bisector) update(r *run, f func(st *Status)) {
	r.mu.Lock()
	f(&r.st)
	r.mu.Unlock()
	b.save(r)
}

func (b *Bisector) loop(ctx context.Context, r *run, dir string, o Options) {
	defer close(r.done)
	finish := func(state, msg string) {
		now := time.Now().UTC()
		b.update(r, func(st *Status) {
			st.State, st.Message, st.FinishedAt, st.Current = state, msg, &now, ""
		})
		b.log.Info("bisection finished", "bisect", r.st.ID, "state", state, "msg", msg)
	}
	good := append([]string{}, o.Good...)
	bad := o.Bad
	skipped := map[string]bool{}
	prev := "" // the tree in the work dir
	for {
		if ctx.Err() != nil {
			finish("canceled", "canceled")
			return
		}
		cands, err := b.candidates(ctx, o.Src, dir, bad, good)
		if err != nil {
			finish("failed", err.Error())
			return
		}
		// cands: commits in (good, bad], best split first. One left: it is
		// the culprit.
		var next string
		var untested []string
		for _, c := range cands {
			if c != bad && !skipped[c] {
				untested = append(untested, c)
			}
		}
		b.update(r, func(st *Status) {
			st.Remaining = len(cands)
			st.StepsLeft = int(math.Ceil(math.Log2(float64(max(len(cands), 1)))))
		})
		if len(untested) == 0 {
			if len(cands) <= 1 || allSkipped(cands, bad, skipped) && len(cands) == 1 {
				c, _ := b.commitInfo(ctx, o.Src, dir, bad)
				b.update(r, func(st *Status) { st.Culprit = c })
				finish("found", "first bad commit: "+c.Hash[:12]+" "+c.Subject)
				return
			}
			// Only skipped commits remain between good and bad: the
			// culprit is one of them or bad itself.
			var list []Commit
			for _, h := range cands {
				if c, err := b.commitInfo(ctx, o.Src, dir, h); err == nil {
					list = append(list, *c)
				}
			}
			b.update(r, func(st *Status) { st.Candidates = list })
			finish("inconclusive", fmt.Sprintf("the first bad commit is one of %d commits that could not be tested (skipped)", len(list)))
			return
		}
		next = untested[0]
		step := b.test(ctx, r, dir, o, prev, next)
		if step.Verdict != "skip" || step.Build != "" {
			prev = next // the work tree now holds next
		}
		b.update(r, func(st *Status) { st.Steps = append(st.Steps, step) })
		if ctx.Err() != nil {
			finish("canceled", "canceled")
			return
		}
		switch step.Verdict {
		case "good":
			good = append(good, next)
		case "bad":
			bad = next
			b.update(r, func(st *Status) { st.Bad = bad })
		default:
			skipped[next] = true
		}
	}
}

func allSkipped(cands []string, bad string, skipped map[string]bool) bool {
	for _, c := range cands {
		if c != bad && !skipped[c] {
			return false
		}
	}
	return true
}

// candidates lists the commits in (good, bad], best bisection point first.
func (b *Bisector) candidates(ctx context.Context, repo, dir, bad string, good []string) ([]string, error) {
	out, code, err := b.bld.Git(ctx, repo, dir, `cd "$REPO" && git rev-list --bisect-all `+shellQuote(bad)+` --not `+shellWords(good))
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("git rev-list: %s", strings.TrimSpace(out))
	}
	// "<hash> (dist=N)", best first.
	return hashLines(out), nil
}

func (b *Bisector) commitInfo(ctx context.Context, repo, dir, hash string) (*Commit, error) {
	out, code, err := b.bld.Git(ctx, repo, dir, `cd "$REPO" && git log -1 --format='%H%x1f%s%x1f%an%x1f%aI' `+shellQuote(hash))
	if err != nil || code != 0 {
		return &Commit{Hash: hash}, fmt.Errorf("git log: %v %s", err, out)
	}
	f := strings.Split(strings.TrimSpace(lastLine(out)), "\x1f")
	c := &Commit{Hash: hash}
	if len(f) == 4 {
		c.Subject, c.Author = f[1], f[2]
		c.Date, _ = time.Parse(time.RFC3339, f[3])
	}
	return c, nil
}

// checkout puts commit's tree into dir/src: all of it the first time, then
// only what changed since prev (unchanged files keep their mtimes, so the
// kernel builds incrementally).
func (b *Bisector) checkout(ctx context.Context, repo, dir, prev, commit string) error {
	merge := "read-tree --reset -u " + shellQuote(commit)
	if prev != "" {
		merge = "read-tree -m -u " + shellQuote(prev) + " " + shellQuote(commit)
	}
	out, code, err := b.bld.Git(ctx, repo, dir, `set -e
export GIT_DIR="$(git -C "$REPO" rev-parse --absolute-git-dir)" GIT_WORK_TREE="$WORK/src" GIT_INDEX_FILE="$WORK/index"
git `+merge)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("checkout: %s", strings.TrimSpace(out))
	}
	return nil
}

func (b *Bisector) test(ctx context.Context, r *run, dir string, o Options, prev, hash string) (step Step) {
	t0 := time.Now()
	c, _ := b.commitInfo(ctx, o.Src, dir, hash)
	step.Commit = *c
	defer func() { step.Seconds = time.Since(t0).Round(time.Second).Seconds() }()
	cur := func(s string) {
		b.update(r, func(st *Status) { st.Current = hash[:12] + ": " + s })
	}
	skip := func(why string) Step { step.Verdict, step.Reason = "skip", why; return step }

	cur("checking out")
	if err := b.checkout(ctx, o.Src, dir, prev, hash); err != nil {
		return skip(err.Error())
	}
	cur("building the kernel")
	ks, err := b.bld.StartKernel(ctx, build.KernelOptions{Src: filepath.Join(dir, "src"), Preset: o.Preset, Config: o.Config})
	if err != nil {
		return skip("kernel build: " + err.Error())
	}
	step.Build = ks.ID
	if ks, err = b.bld.Wait(ctx, ks.ID, 30); err != nil || ks.State != "succeeded" {
		why := "kernel build failed"
		if ks != nil {
			why += ": " + lastLines(ks.LogTail, 5)
		}
		return skip(why)
	}
	var kos []string
	if o.ModuleSrc != "" {
		cur("building the module")
		ms, err := b.bld.StartModule(ctx, build.ModuleOptions{Src: o.ModuleSrc, Kernel: ks.ID})
		if err == nil {
			ms, err = b.bld.Wait(ctx, ms.ID, 30)
		}
		if err != nil || ms.State != "succeeded" {
			why := "module build failed"
			if ms != nil {
				why += ": " + lastLines(ms.LogTail, 5)
			} else if err != nil {
				why += ": " + err.Error()
			}
			return skip(why)
		}
		for name, p := range ms.Artifacts {
			if strings.HasSuffix(name, ".ko") {
				kos = append(kos, p)
			}
		}
	}

	cur("booting")
	vm, err := b.mgr.Create(ctx, vmm.CreateOptions{Image: o.Image, Kernel: ks.ID, KernelAppend: o.Append, RAM: o.RAM, CPUs: o.CPUs,
		Name: "bisect-" + r.st.ID + "-" + hash[:8]})
	if err != nil {
		return skip("VM: " + err.Error())
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		_ = b.mgr.Destroy(dctx, vm.ID)
	}()
	crashed := func() (string, bool) {
		// The first crash of this boot (this VM runs one kernel, once).
		for _, e := range vm.Events.Since(0, []string{events.ClassCrash}) {
			rep, err := b.mgr.CrashReport(ctx, vm.ID, vmm.CrashReportOptions{Seq: e.Seq, MaxBytes: 1024})
			if err == nil {
				return rep.Signature, true
			}
			return e.Type, true
		}
		return "", false
	}
	re, err := regexp.Compile(o.WaitFor)
	if err != nil {
		return skip("wait_for_serial: " + err.Error())
	}
	con, err := vm.Console()
	if err != nil {
		return skip("serial console: " + err.Error())
	}
	bctx, bcancel := context.WithTimeout(ctx, o.BootWait)
	booted := make(chan error, 1)
	go func() { _, _, err := con.WaitFor(bctx, 0, re); booted <- err }()
	select {
	case err = <-booted:
	case <-waitCrash(bctx, vm):
		err = errors.New("crashed")
	}
	bcancel()
	if sig, ok := crashed(); ok {
		step.Verdict, step.Reason, step.Signature = "bad", "crashed while booting", sig
		return step
	}
	if err != nil {
		return skip(fmt.Sprintf("did not boot within %s (no %q on the serial console)", o.BootWait, o.WaitFor))
	}
	if len(kos) > 0 {
		cur("copying the module")
		for _, ko := range kos {
			data, err := os.ReadFile(ko)
			if err == nil {
				err = vm.QGA().WriteFile(ctx, "/root/"+filepath.Base(ko), data)
			}
			if err != nil {
				return skip("copying " + filepath.Base(ko) + ": " + err.Error())
			}
		}
	}
	for i := 1; i <= o.Runs; i++ {
		cur(fmt.Sprintf("testing (run %d of %d)", i, o.Runs))
		res := b.mgr.ReproOnce(ctx, vm.ID, i, vmm.ReproOptions{Path: "/bin/sh", Args: []string{"-c", o.Test}, Timeout: o.TestWait, CrashWait: 5 * time.Second})
		switch res.Outcome {
		case "crash":
			sig, _ := crashed()
			step.Verdict, step.Reason, step.Signature = "bad", fmt.Sprintf("crashed (run %d)", i), sig
			return step
		case "failed":
			if res.ExitCode != nil && *res.ExitCode == 125 {
				return skip("the test exited 125 (cannot test this commit)")
			}
			step.Verdict, step.Reason = "bad", fmt.Sprintf("the test exited %d (run %d)", derefInt(res.ExitCode), i)
			return step
		case "timeout":
			if !o.HangIsGood {
				step.Verdict, step.Reason = "bad", fmt.Sprintf("the test hung for %s (run %d)", o.TestWait, i)
				return step
			}
		case "error":
			return skip("guest agent: " + res.Error)
		}
	}
	step.Verdict, step.Reason = "good", fmt.Sprintf("the test passed %d time(s)", o.Runs)
	return step
}

func waitCrash(ctx context.Context, vm *vmm.VM) <-chan struct{} {
	ch := make(chan struct{})
	go func() {
		if len(vm.Events.Wait(ctx, 0, []string{events.ClassCrash})) > 0 {
			close(ch)
		}
	}()
	return ch
}

func derefInt(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

var hashRe = regexp.MustCompile(`(?m)^([0-9a-f]{40,64})\b`)

func hashLines(out string) []string {
	var hs []string
	for _, m := range hashRe.FindAllStringSubmatch(out, -1) {
		hs = append(hs, m[1])
	}
	return hs
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return l[len(l)-1]
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func shellWords(ws []string) string {
	q := make([]string, len(ws))
	for i, w := range ws {
		q[i] = shellQuote(w)
	}
	return strings.Join(q, " ")
}

func newID() string {
	return fmt.Sprintf("%08x", uint32(time.Now().UnixNano()^int64(os.Getpid())<<16))
}

// Remove deletes a finished bisection: its status and its copy of the
// source tree (gc).
func (b *Bisector) Remove(id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid bisection id %q", id)
	}
	b.mu.Lock()
	r, ok := b.runs[id]
	if ok {
		r.mu.Lock()
		running := r.st.State == "running"
		r.mu.Unlock()
		if running {
			b.mu.Unlock()
			return fmt.Errorf("bisection %s is running", id)
		}
		delete(b.runs, id)
	}
	b.mu.Unlock()
	return os.RemoveAll(filepath.Join(b.root, "bisect", id))
}

// Dir is where a bisection keeps its work tree.
func (b *Bisector) Dir(id string) string { return filepath.Join(b.root, "bisect", id) }

var idRe = regexp.MustCompile(`^[0-9a-f]{8}$`)
