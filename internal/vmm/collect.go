package vmm

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"qfa/internal/events"
	"qfa/internal/qga"
	"qfa/internal/tailout"
)

// Collected files: what was taken out of a VM (guest files, memory dumps,
// packet captures), in QFA_ROOT/collected/<vm>/<id>/<name>, described by
// <id>.json next to the directory. They outlive the VM. The description is
// written last: a directory without one is a copy that never finished.

const collectedDir = "collected"

const (
	pullDefaultMax = 16 << 30
	pullMaxFiles   = 64
	diskCheckEvery = 256 << 20
)

// Artifact is one collected file.
type Artifact struct {
	ID      string    `json:"id"`
	VM      string    `json:"vm"`
	VMName  string    `json:"vm_name,omitempty"`
	Kind    string    `json:"kind"` // file, dump, capture, process, crash, trace, corpus, fuzz-input
	Name    string    `json:"name"`
	Source  string    `json:"source"` // the guest path, or the file in the VM's run dir
	Offset  int64     `json:"offset,omitempty"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	Created time.Time `json:"created"`
	Note    string    `json:"note,omitempty"`
	// Truncated: the guest file goes on past max_bytes.
	Truncated bool `json:"truncated,omitempty"`
	// CrashSeq is the VM's latest crash event when the file was collected.
	CrashSeq int64  `json:"crash_seq,omitempty"`
	Path     string `json:"path"` // on the qfa host; not stored
	// Who may use it once the VM is gone.
	Owner  string            `json:"owner,omitempty"`
	Shares map[string]string `json:"shares,omitempty"`
}

// PullOptions says which guest files to collect.
type PullOptions struct {
	Path     string // absolute; * and ? match in it
	Offset   int64
	MaxBytes int64 // per file; 0: pullDefaultMax
	Note     string
}

// PullResult is the result of a pull task.
type PullResult struct {
	Artifacts []Artifact `json:"artifacts"`
	Failed    []string   `json:"failed,omitempty"`
}

func (m *Manager) collectDir(vm string) string {
	return filepath.Join(m.cfg.Root, collectedDir, vm)
}

// artifactName is a guest path's last element, safe as a host file name.
func artifactName(p string) string {
	p = strings.TrimRight(p, `/\`)
	p = p[strings.LastIndexAny(p, `/\`)+1:]
	p = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._-+@ ", r):
			return r
		}
		return '_'
	}, p)
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, ".") {
		p = "_" + p[1:]
	}
	if p == "" {
		p = "file"
	}
	if len(p) > 120 {
		p = p[:60] + p[len(p)-60:] // keep the extension
	}
	return p
}

// collect stores the file write makes, and describes in a, as an artifact
// of vm.
func (m *Manager) collect(vm *VM, a Artifact, write func(file string, a *Artifact) error) (*Artifact, error) {
	a.ID, a.VM, a.VMName, a.Created = newID(), vm.ID, vm.Name, time.Now().UTC()
	a.Owner, a.Shares = vm.Access()
	if ev := vm.Events.Since(0, []string{events.ClassCrash}); len(ev) > 0 {
		a.CrashSeq = ev[len(ev)-1].Seq
	}
	dir := filepath.Join(m.collectDir(vm.ID), a.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	a.Path = filepath.Join(dir, a.Name)
	err := write(a.Path, &a)
	if err == nil {
		err = m.describe(&a)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		_ = os.Remove(m.collectDir(vm.ID)) // if empty
		return nil, err
	}
	return &a, nil
}

func (m *Manager) describe(a *Artifact) error {
	st, err := os.Stat(a.Path)
	if err != nil {
		return err
	}
	a.Size = st.Size()
	stored := *a
	stored.Path = ""
	b, err := json.MarshalIndent(&stored, "", "  ")
	if err != nil {
		return err
	}
	file := filepath.Join(m.collectDir(a.VM), a.ID+".json")
	if err := os.WriteFile(file+".tmp", b, 0o644); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

// PullFiles copies guest files into the VM's collected files, as a task
// with a PullResult.
func (m *Manager) PullFiles(ctx context.Context, id string, o PullOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if o.Path == "" {
		return nil, errors.New("give the guest path")
	}
	if o.Offset < 0 || o.MaxBytes < 0 {
		return nil, errors.New("offset and max_bytes must not be negative")
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = pullDefaultMax
	}
	return m.StartTask(ctx, "file_pull", id, "Collect "+o.Path, func(ctx context.Context, t *TaskRun) (any, error) {
		paths := []string{o.Path}
		if strings.ContainsAny(o.Path, "*?") {
			var err error
			if paths, err = expandGuest(ctx, vm, o.Path); err != nil {
				return nil, err
			}
			t.Logf("%d files match", len(paths))
		}
		res := &PullResult{Artifacts: []Artifact{}}
		for i, p := range paths {
			a, err := m.pullFile(ctx, vm, p, Artifact{Kind: "file", Name: artifactName(p), Source: p, Offset: o.Offset, Note: o.Note}, o, func(f float64) { t.SetProgress((float64(i) + f) / float64(len(paths))) })
			if err == nil {
				res.Artifacts = append(res.Artifacts, *a)
			}
			if ctx.Err() != nil {
				// A stopped task leaves nothing behind.
				for _, a := range res.Artifacts {
					_ = m.DeleteArtifact(a.ID)
				}
				return nil, ctx.Err()
			}
			if err != nil {
				t.Logf("%s: %v", p, err)
				res.Failed = append(res.Failed, p+": "+err.Error())
				continue
			}
			t.Logf("%s: %d bytes, sha256 %s", p, a.Size, a.SHA256)
		}
		if len(res.Artifacts) == 0 {
			return res, errors.New(res.Failed[0])
		}
		return res, nil
	}), nil
}

func (m *Manager) pullFile(ctx context.Context, vm *VM, path string, a Artifact, o PullOptions, progress func(float64)) (*Artifact, error) {
	h := sha256.New()
	return m.collect(vm, a, func(file string, a *Artifact) error {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		checked, ended := int64(-diskCheckEvery), false
		eof, err := vm.QGA().CopyFile(ctx, path, o.Offset, o.MaxBytes, io.MultiWriter(f, h), func(done, size int64) error {
			total := int64(0) // unknown
			if size >= 0 {
				total = min(max(size-o.Offset, 0), o.MaxBytes)
			}
			if done-checked >= diskCheckEvery {
				checked = done
				if err := m.checkDisk(max(total-done, 0), "the guest file"); err != nil {
					return err
				}
			}
			if total > 0 {
				progress(min(float64(done)/float64(total), 1))
			}
			// The file may end exactly at max_bytes.
			if size >= 0 && o.Offset+done >= size {
				ended = true
			}
			return nil
		})
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		a.SHA256, a.Truncated = hex.EncodeToString(h.Sum(nil)), !(eof || ended)
		return err
	})
}

// globScript prints the regular files its argument matches. With IFS empty
// the pattern is expanded but not split at spaces.
const globScript = `IFS=; for f in $1; do [ -f "$f" ] && printf '%s\n' "$f"; done; :`

// globArgs is the guest command that lists the files matching pattern.
func globArgs(windows bool, pattern string) (string, []string) {
	if !windows {
		return "/bin/sh", []string{"-c", globScript, "sh", pattern}
	}
	// PowerShell takes the typographic quotes for ' too: pass the pattern
	// as base64 instead of quoting it.
	p := base64.StdEncoding.EncodeToString([]byte(pattern))
	script := `$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false;` +
		`$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + p + `'));` +
		`Get-ChildItem -Path $p -File -Force -ErrorAction SilentlyContinue|ForEach-Object{$_.FullName}`
	var u []byte
	for _, c := range utf16.Encode([]rune(script)) {
		u = append(u, byte(c), byte(c>>8))
	}
	return `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		[]string{"-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(u)}
}

func expandGuest(ctx context.Context, vm *VM, pattern string) ([]string, error) {
	path, args := globArgs(vm.OS == "windows", pattern)
	ectx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	r, err := vm.QGA().Exec(ectx, path, args, nil, 256<<10)
	if err != nil {
		return nil, err
	}
	if !r.Exited {
		return nil, errors.New("listing the matching files timed out")
	}
	var out []string
	for _, l := range strings.Split(r.Stdout, "\n") {
		if l = strings.TrimSuffix(l, "\r"); l != "" {
			out = append(out, l)
		}
	}
	switch {
	case len(out) == 0:
		return nil, fmt.Errorf("no file matches %s", pattern)
	case r.StdoutTruncated || len(out) > pullMaxFiles:
		return nil, fmt.Errorf("%d files or more match %s; at most %d at a time", len(out), pattern, pullMaxFiles)
	}
	return out, nil
}

// SaveArtifact keeps the VM's latest memory dump ("dump": kd_dump,
// linux_dump and mem_analyze replace it) or packet captures ("capture") as
// collected files, as a task with a PullResult.
func (m *Manager) SaveArtifact(ctx context.Context, id, what, note string) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	var files []string
	switch what {
	case "dump":
		// The newest one; names are timestamps.
		all, _ := filepath.Glob(filepath.Join(vm.RunDir(), "dumps", "*"))
		sort.Strings(all)
		if len(all) > 0 {
			files = all[len(all)-1:]
		}
	case "capture":
		files, _ = filepath.Glob(filepath.Join(vm.RunDir(), "capture-*.pcap"))
	default:
		return nil, fmt.Errorf("what must be dump or capture, not %q", what)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("VM %s has no %s to keep (kd_dump, linux_dump and mem_analyze write dumps; net_capture captures)", id, what)
	}
	return m.StartTask(ctx, "artifact_save", id, "Keep the "+what, func(ctx context.Context, t *TaskRun) (any, error) {
		res := &PullResult{Artifacts: []Artifact{}}
		for i, src := range files {
			part := func(f float64) { t.SetProgress((float64(i) + f) / float64(len(files))) }
			a, err := m.saveFile(ctx, vm, what, src, note, part)
			if err != nil {
				for _, a := range res.Artifacts {
					_ = m.DeleteArtifact(a.ID)
				}
				return nil, err
			}
			res.Artifacts = append(res.Artifacts, *a)
		}
		return res, nil
	}), nil
}

func (m *Manager) saveFile(ctx context.Context, vm *VM, kind, src, note string, progress func(float64)) (*Artifact, error) {
	h := sha256.New()
	a := Artifact{Kind: kind, Name: filepath.Base(src), Source: filepath.Base(src), Note: note}
	return m.collect(vm, a, func(file string, a *Artifact) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		st, err := in.Stat()
		if err != nil {
			return err
		}
		size := max(st.Size(), 1)
		var done int64
		rd := readerFunc(func(b []byte) (int, error) {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			n, err := in.Read(b)
			done += int64(n)
			progress(min(float64(done)/float64(size), 1))
			return n, err
		})
		// A finished dump is never written again: link it. A capture may
		// still be growing.
		if kind == "dump" && os.Link(src, file) == nil {
			_, err = io.CopyBuffer(h, rd, make([]byte, 1<<20))
			a.SHA256 = hex.EncodeToString(h.Sum(nil))
			return err
		}
		if err := m.checkDisk(st.Size(), "the "+kind); err != nil {
			return err
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, err = io.CopyBuffer(io.MultiWriter(f, h), rd, make([]byte, 1<<20))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		a.SHA256 = hex.EncodeToString(h.Sum(nil))
		return err
	})
}

// hashWriter hashes what it writes.
type hashWriter struct {
	io.Writer
	h hash.Hash
}

func newHashWriter(w io.Writer) *hashWriter {
	h := sha256.New()
	return &hashWriter{io.MultiWriter(w, h), h}
}

func (w *hashWriter) sum() string { return hex.EncodeToString(w.h.Sum(nil)) }

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

// Artifacts lists collected files, newest first (vm: only that VM's, also
// a destroyed one's).
func (m *Manager) Artifacts(vm string) ([]Artifact, error) {
	if vm == "" {
		vm = "*"
	} else if !idRe.MatchString(vm) {
		return nil, fmt.Errorf("invalid VM id %q", vm)
	}
	files, err := filepath.Glob(filepath.Join(m.collectDir(vm), "*.json"))
	if err != nil {
		return nil, err
	}
	out := []Artifact{}
	for _, f := range files {
		if a, err := readArtifact(f); err == nil {
			out = append(out, *a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

func readArtifact(file string) (*Artifact, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	a := &Artifact{}
	if err := json.Unmarshal(b, a); err != nil {
		return nil, err
	}
	a.Path = filepath.Join(strings.TrimSuffix(file, ".json"), a.Name)
	return a, nil
}

// Artifact returns a collected file by id.
func (m *Manager) Artifact(id string) (*Artifact, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("invalid artifact id %q", id)
	}
	files, _ := filepath.Glob(filepath.Join(m.collectDir("*"), id+".json"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no artifact %q (artifact_list)", id)
	}
	return readArtifact(files[0])
}

// DeleteArtifact removes a collected file.
func (m *Manager) DeleteArtifact(id string) error {
	a, err := m.Artifact(id)
	if err != nil {
		return err
	}
	dir := filepath.Dir(a.Path)
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.Remove(dir + ".json"); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(dir)) // the VM's last one
	return nil
}

// cleanCollected removes copies a stopped server left unfinished.
func (m *Manager) cleanCollected() {
	dirs, _ := filepath.Glob(filepath.Join(m.collectDir("*"), "*"))
	for _, d := range dirs {
		if !idRe.MatchString(filepath.Base(d)) {
			continue
		}
		if _, err := os.Stat(d + ".json"); errors.Is(err, os.ErrNotExist) {
			_ = os.RemoveAll(d)
		}
	}
}

// ------------------------------------------------------- background commands

// ownGroup runs its arguments as the leader of a process group, in the
// same PID, so that stopping the command stops its children too. setsid
// forks when its caller already leads a group: then it is not needed.
const ownGroup = `read -r s < /proc/$$/stat; s=${s##*) }; s=${s#* }; s=${s#* }
if [ "${s%% *}" != "$$" ] && command -v setsid >/dev/null 2>&1; then exec setsid "$@"; fi
exec "$@"`

// killGroup stops the process group (or, without one, the process) $1.
const killGroup = `kill -s TERM -- "-$1" 2>/dev/null || kill -s TERM "$1" 2>/dev/null || exit 0
for i in 1 2 3; do sleep 1; kill -s 0 -- "-$1" 2>/dev/null || kill -s 0 "$1" 2>/dev/null || exit 0; done
kill -s KILL -- "-$1" 2>/dev/null || kill -s KILL "$1" 2>/dev/null; :`

// ExecOptions is a guest command to run in the background.
type ExecOptions struct {
	Path     string
	Args     []string
	Stdin    []byte
	Title    string
	Timeout  time.Duration
	MaxBytes int
}

// ExecTask starts a guest command and follows it as a task, whose result
// is the command's (qga.ExecResult). Stopping the task, or the timeout,
// kills the command. While the VM is paused (a debugger holds it) the
// task waits.
func (m *Manager) ExecTask(ctx context.Context, id string, o ExecOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	path, args := o.Path, o.Args
	// Through the helper, its output can be seen before it ends.
	partial, forget, note := "", func() {}, ""
	hctx, hcancel := context.WithTimeout(ctx, 2*time.Minute)
	helper, err := pushHelper(hctx, vm)
	hcancel()
	if err == nil {
		partial, forget = guestTemp(ctx, vm, helper, "out-"+newID())
		path, args = helper, append([]string{"tail", partial, "--", path}, args...)
	} else {
		note = "its output comes at the end only: " + err.Error()
	}
	if vm.OS != "windows" {
		path, args = "/bin/sh", append([]string{"-c", ownGroup, "sh", path}, args...)
	}
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	pid, err := vm.QGA().Start(sctx, path, args, o.Stdin)
	cancel()
	if err != nil {
		return nil, err
	}
	title := o.Title
	if r := []rune(title); len(r) > 100 {
		title = string(r[:100]) + "…"
	}
	return m.StartTask(ctx, "guest_exec", id, title, func(ctx context.Context, t *TaskRun) (any, error) {
		t.Logf("PID %d", pid)
		if note != "" {
			t.Logf("%s", note)
		}
		t.partial = partial
		tctx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		res, err := m.followExec(tctx, vm, pid, o.MaxBytes, t)
		if err != nil {
			return res, err // the task keeps the output seen
		}
		if res.Exited {
			t.setOutput(nil)
			return res, nil
		}
		// Stopped or timed out.
		defer forget()
		kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer kcancel()
		m.killExec(kctx, vm, pid)
		kres, kerr := m.followExec(kctx, vm, pid, o.MaxBytes, t)
		if kres != nil {
			res = kres
		}
		if res.Exited {
			t.setOutput(nil)
		}
		res.TimedOut = ctx.Err() == nil
		if kerr != nil || !res.Exited {
			t.Logf("PID %d may still be running in the guest", pid)
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		return res, fmt.Errorf("timed out after %s", o.Timeout)
	}), nil
}

// followExec polls until the command exits (res.Exited) or ctx ends.
func (m *Manager) followExec(ctx context.Context, vm *VM, pid, maxOut int, t *TaskRun) (*qga.ExecResult, error) {
	res := &qga.ExecResult{PID: pid}
	delay := 100 * time.Millisecond
	quiet := false
	for {
		if cur, err := m.Get(vm.ID); err != nil || cur != vm {
			return res, errors.New("the VM was destroyed")
		}
		q, err := vm.QMP()
		if err != nil {
			return res, fmt.Errorf("the VM stopped: %w", err)
		}
		// A paused guest cannot answer, and an answer that comes after its
		// request timed out is lost with the command's output.
		var st struct {
			Running bool `json:"running"`
		}
		qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err = q.Execute(qctx, "query-status", nil, &st)
		cancel()
		if err == nil && st.Running {
			pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			r, err := vm.QGA().ExecStatus(pctx, pid, maxOut)
			cancel()
			var qerr *qga.Error
			switch {
			case err == nil && r.Exited:
				return r, nil
			case errors.As(err, &qerr):
				return res, fmt.Errorf("the guest agent no longer knows PID %d (was the VM restored or rebooted?): %w", pid, err)
			case err != nil && !quiet:
				quiet = true
				t.Logf("the guest agent does not answer, still trying: %v", err)
			case err == nil:
				quiet = false
				m.partialOutput(vm, t)
			}
		}
		select {
		case <-ctx.Done():
			return res, nil
		case <-time.After(delay):
		}
		delay = min(delay*2, 2*time.Second)
	}
}

// partialOutput reads what a task's command has written so far.
func (m *Manager) partialOutput(vm *VM, t *TaskRun) {
	if t == nil || t.partial == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, _, err := vm.QGA().ReadFile(ctx, t.partial, 0, 256<<10)
	o := &tailout.Output{}
	if err != nil || json.Unmarshal(b, o) != nil {
		return // nothing written yet, or it has just ended
	}
	o.At = time.Now().UTC()
	t.setOutput(o)
}

func (m *Manager) killExec(ctx context.Context, vm *VM, pid int) {
	p := fmt.Sprint(pid)
	if vm.OS == "windows" {
		_, _ = vm.QGA().Exec(ctx, `C:\Windows\System32\taskkill.exe`, []string{"/T", "/F", "/PID", p}, nil, 4096)
		return
	}
	_, _ = vm.QGA().Exec(ctx, "/bin/sh", []string{"-c", killGroup, "sh", p}, nil, 4096)
}
