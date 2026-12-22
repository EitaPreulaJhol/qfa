package vmm

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"qfa/internal/events"
)

// crash_collect: what there is to know about a crash, in one archive.

// CrashCollectOptions configures CrashCollect.
type CrashCollectOptions struct {
	Seq          int64 // the crash event; 0: the latest
	Memory       bool  // with the guest's memory
	ModuleBuilds []string
	Note         string
}

type crashManifest struct {
	VM        map[string]any `json:"vm"`
	Collected time.Time      `json:"collected"`
	Crash     events.Event   `json:"crash"`
	Title     string         `json:"title,omitempty"`
	Signature string         `json:"signature,omitempty"`
	Files     []string       `json:"files"`
	Missing   []string       `json:"missing,omitempty"` // and why
}

// CrashCollect archives a crash as a task with a PullResult.
func (m *Manager) CrashCollect(ctx context.Context, id string, o CrashCollectOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	ev, err := pickCrash(vm.Events.Since(0, []string{events.ClassCrash, events.ClassLifecycle, events.ClassSnapshot}), o.Seq)
	if err != nil {
		return nil, err
	}
	return m.StartTask(ctx, "crash_collect", id, fmt.Sprintf("Collect crash %d (%s)", ev.Seq, ev.Type), func(ctx context.Context, t *TaskRun) (any, error) {
		name := vm.Name
		if name == "" {
			name = vm.ID
		}
		a := Artifact{Kind: "crash", Name: artifactName(fmt.Sprintf("crash-%s-%d.tar.gz", name, ev.Seq)), Source: ev.Type + ": " + ev.Detail, Note: o.Note}
		got, err := m.collect(vm, a, func(file string, a *Artifact) error {
			a.CrashSeq = ev.Seq
			return m.archiveCrash(ctx, vm, ev, o, t, file, a)
		})
		if err != nil {
			return nil, err
		}
		return &PullResult{Artifacts: []Artifact{*got}}, nil
	}), nil
}

func (m *Manager) archiveCrash(ctx context.Context, vm *VM, ev events.Event, o CrashCollectOptions, t *TaskRun, file string, a *Artifact) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	gz, _ := gzip.NewWriterLevel(io.MultiWriter(f, h), gzip.BestSpeed)
	tw := tar.NewWriter(gz)

	// Not vm.json: it has the cloud-init user data.
	mf := &crashManifest{Collected: time.Now().UTC(), Crash: ev, Files: []string{}, VM: map[string]any{
		"id": vm.ID, "name": vm.Name, "os": vm.OS, "image": vm.Image, "kernel_build": vm.Kernel, "kernel_append": vm.KernelAppend,
		"ram": vm.RAM, "cpus": vm.CPUs, "cpu": vm.CPU, "accel": vm.Accel, "vbs": vm.VBS, "profile": vm.Profile}}
	var werr error // writing the archive: fatal, unlike a missing part
	add := func(name string, b []byte) {
		if werr != nil {
			return
		}
		if werr = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: mf.Collected}); werr == nil {
			_, werr = tw.Write(b)
		}
		mf.Files = append(mf.Files, name)
	}
	miss := func(what string, err error) {
		mf.Missing = append(mf.Missing, what+": "+err.Error())
		t.Logf("without %s: %v", what, err)
	}
	addJSON := func(name string, v any) {
		if b, err := json.MarshalIndent(v, "", "  "); err != nil {
			miss(name, err)
		} else {
			add(name, b)
		}
	}
	addFile := func(name, src string, progress func(float64)) error {
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		st, err := in.Stat()
		if err != nil || werr != nil {
			return err
		}
		if werr = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: st.Size(), ModTime: mf.Collected}); werr != nil {
			return nil
		}
		var done int64
		_, werr = io.CopyBuffer(tw, readerFunc(func(b []byte) (int, error) {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			n, err := in.Read(b)
			done += int64(n)
			if progress != nil {
				progress(float64(done) / float64(max(st.Size(), 1)))
			}
			return n, err
		}), make([]byte, 1<<20))
		mf.Files = append(mf.Files, name)
		return nil
	}

	// First what goes on changing: the CPUs, the memory and the screen.
	if q, err := vm.QMP(); err != nil {
		miss("registers.txt", err)
	} else {
		var regs string
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := q.Execute(rctx, "human-monitor-command", map[string]any{"command-line": "info registers -a"}, &regs)
		cancel()
		if err != nil {
			miss("registers.txt", err)
		} else {
			add("registers.txt", []byte(regs))
		}
	}
	t.SetProgress(0.05)
	if o.Memory {
		format, ext := "elf", linuxDumpExt
		if vm.OS == "windows" {
			format, ext = "win-dmp", ".dmp"
		}
		// The dump, and the archive with it at worst uncompressed.
		if err := m.checkDisk(2*vm.ramBytes(), "the memory dump and its archive"); err != nil {
			return err
		}
		dump, size, d, err := m.dumpGuest(ctx, vm, format, ext)
		if err != nil {
			miss("memory"+ext, err)
		} else {
			t.Logf("memory: %d MiB dumped in %s", size>>20, d.Round(time.Millisecond))
			t.SetProgress(0.15)
			if err := addFile("memory"+ext, dump, func(f float64) { t.SetProgress(0.15 + 0.7*f) }); err != nil {
				miss("memory"+ext, err)
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if vm.RR != "" {
		miss("screen.png", errors.New("record/replay VMs have no display"))
	} else if png, err := m.Screenshot(ctx, vm.ID); err != nil {
		miss("screen.png", err)
	} else {
		add("screen.png", png)
	}
	if r, err := m.CrashReport(ctx, vm.ID, CrashReportOptions{Seq: ev.Seq, ModuleBuilds: o.ModuleBuilds, MaxBytes: 256 << 10}); err != nil {
		miss("report.json", err)
	} else {
		mf.Title, mf.Signature = r.Title, r.Signature
		addJSON("report.json", r)
		if r.Report != "" {
			add("report.txt", []byte(r.Report))
		}
	}
	t.SetProgress(0.9)
	if con, err := vm.Console(); err != nil {
		miss("serial.log", err)
	} else {
		var log []byte
		for cur, more := int64(0), true; more; {
			var b []byte
			b, cur, _, more = con.Read(cur, 1<<20)
			if len(b) == 0 {
				break
			}
			log = append(log, b...)
		}
		add("serial.log", log)
	}
	addJSON("events.json", vm.Events.Since(0, nil))
	m.crashModules(ctx, vm, add, miss)
	if vm.OS != "windows" && vm.Kernel != "" {
		if err := addFile("System.map", filepath.Join(m.cfg.Root, "artifacts", "kernels", vm.Kernel, "System.map"), nil); err != nil {
			miss("System.map", err)
		}
	}
	addJSON("manifest.json", mf)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, step := range []func() error{func() error { return werr }, tw.Close, gz.Close, f.Close} {
		if err := step(); err != nil {
			return err
		}
	}
	a.SHA256 = hex.EncodeToString(h.Sum(nil))
	if mf.Title != "" {
		a.Source = mf.Title
	}
	return nil
}

// crashModules lists the loaded modules, if the guest survived.
func (m *Manager) crashModules(ctx context.Context, vm *VM, add func(string, []byte), miss func(string, error)) {
	gctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	pctx, pcancel := context.WithTimeout(gctx, 5*time.Second)
	err := vm.QGA().Ping(pctx)
	pcancel()
	if err != nil {
		miss("modules.txt", errors.New("the guest agent does not answer"))
		return
	}
	path, args := "/bin/sh", []string{"-c", "uname -a; cat /proc/cmdline; echo; cat /proc/modules"}
	if vm.OS == "windows" {
		if path, err = pushWinHelper(gctx, vm.QGA()); err != nil {
			miss("modules.txt", err)
			return
		}
		args = []string{"modules"}
	}
	r, err := vm.QGA().Exec(gctx, path, args, nil, 1<<20)
	if err := guestOK(r, err); err != nil {
		miss("modules.txt", err)
		return
	}
	add("modules.txt", []byte(strings.ReplaceAll(r.Stdout, "\r\n", "\n")))
}
