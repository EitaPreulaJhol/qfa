package vmm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"qfa/internal/linhelper"
	"qfa/internal/qga"
)

// proc_dump: the memory and threads of one guest process, written in the
// guest by qfa's helper (a core file on Linux, a minidump on Windows) and
// kept as a collected file.

// ProcDumpOptions names the process.
type ProcDumpOptions struct {
	PID  int
	Name string
	Mini bool
	Note string
}

const (
	linHelperDir = "/var/lib/qfa"
	linCoresDir  = linHelperDir + "/cores"
	winCoresDir  = `C:\qfa\cores`
	corePattern  = "/proc/sys/kernel/core_pattern"
)

// ProcDump dumps a process as a task with a PullResult.
func (m *Manager) ProcDump(ctx context.Context, id string, o ProcDumpOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if (o.PID > 0) == (o.Name != "") || o.PID < 0 {
		return nil, errors.New("give pid or name")
	}
	who := o.Name
	if who == "" {
		who = fmt.Sprintf("PID %d", o.PID)
	}
	return m.StartTask(ctx, "proc_dump", id, "Dump "+who, func(ctx context.Context, t *TaskRun) (any, error) {
		helper, err := pushHelper(ctx, vm)
		if err != nil {
			return nil, err
		}
		sub, out, ext := "dump", linHelperDir+"/dump-"+t.ID+".core", ".core"
		if vm.OS == "windows" {
			sub, out, ext = "procdump", helper[:strings.LastIndexByte(helper, '\\')+1]+"dump-"+t.ID+".dmp", ".dmp"
		}
		args := []string{sub, "-out", out}
		if o.PID > 0 {
			args = append(args, "-pid", fmt.Sprint(o.PID))
		} else {
			args = append(args, "-name", o.Name)
		}
		if o.Mini {
			args = append(args, "-mini")
		}
		// Whatever happens, the guest does not keep the copy.
		defer func() {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			if vm.OS == "windows" {
				_, _ = vm.QGA().Exec(cctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "del", "/f", "/q", out}, nil, 4096)
			} else {
				_, _ = vm.QGA().Exec(cctx, "/bin/rm", []string{"-f", out}, nil, 4096)
			}
		}()
		pid, err := vm.QGA().Start(ctx, helper, args, nil)
		if err != nil {
			return nil, err
		}
		tctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		defer cancel()
		r, err := m.followExec(tctx, vm, pid, 64<<10, t)
		if err != nil {
			return nil, err
		}
		if !r.Exited {
			m.killExec(context.WithoutCancel(ctx), vm, pid)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("the dump timed out")
		}
		var d struct {
			PID     int    `json:"pid"`
			Name    string `json:"name"`
			Threads int    `json:"threads"`
			Bytes   int64  `json:"bytes"`
		}
		if r.ExitCode == nil || *r.ExitCode != 0 {
			return nil, errors.New(strings.TrimSpace(r.Stderr + r.Stdout))
		}
		if err := json.Unmarshal([]byte(r.Stdout), &d); err != nil {
			return nil, fmt.Errorf("the helper said %q", r.Stdout)
		}
		t.Logf("%s (PID %d): %d threads, %d MiB", d.Name, d.PID, d.Threads, d.Bytes>>20)
		t.SetProgress(0.2)
		a := Artifact{Kind: "process", Name: artifactName(fmt.Sprintf("%s-%d%s", d.Name, d.PID, ext)),
			Source: fmt.Sprintf("%s (PID %d)", d.Name, d.PID), Note: o.Note}
		got, err := m.pullFile(ctx, vm, out, a, PullOptions{MaxBytes: pullDefaultMax}, func(f float64) { t.SetProgress(0.2 + 0.8*f) })
		if err != nil {
			return nil, err
		}
		return &PullResult{Artifacts: []Artifact{*got}}, nil
	}), nil
}

// pushHelper makes sure the guest has qfa's helper and returns its path.
func pushHelper(ctx context.Context, vm *VM) (string, error) {
	g := vm.QGA()
	if vm.OS == "windows" {
		return pushWinHelper(ctx, g)
	}
	sum := sha256.Sum256(linhelper.Exe)
	path := fmt.Sprintf("%s/helper-%x", linHelperDir, sum[:6])
	// The name holds the content's hash and only ever a complete file.
	r, err := g.Exec(ctx, "/bin/sh", []string{"-c", `mkdir -p -m 755 "$1" && uname -m && [ -x "$2" ] && echo have`, "sh", linHelperDir, path}, nil, 4096)
	if err != nil {
		return "", err
	}
	if strings.Contains(r.Stdout, "have") {
		return path, nil
	}
	if !strings.Contains(r.Stdout, "x86_64") {
		return "", fmt.Errorf("qfa's guest helper is for x86-64 Linux, not %q", strings.TrimSpace(r.Stdout+r.Stderr))
	}
	tmp := fmt.Sprintf("%s.%x", path, time.Now().UnixNano())
	if err := g.WriteFile(ctx, tmp, linhelper.Exe); err != nil {
		return "", fmt.Errorf("push qfa-linhelper: %w", err)
	}
	return path, guestOK(g.Exec(ctx, "/bin/sh", []string{"-c", `chmod 755 "$1" && mv -f "$1" "$2"`, "sh", tmp, path}, nil, 4096))
}

// guestOK turns a guest command's failure into an error.
func guestOK(r *qga.ExecResult, err error) error {
	switch {
	case err != nil:
		return err
	case !r.Exited:
		return errors.New("the guest command timed out")
	case r.ExitCode == nil || *r.ExitCode != 0:
		return fmt.Errorf("in the guest: %s", strings.TrimSpace(r.Stderr+r.Stdout))
	}
	return nil
}

// CrashDumps says where a guest keeps the dumps of processes that crash.
type CrashDumps struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path,omitempty"` // for guest_file_pull
	Message string `json:"message,omitempty"`
}

// coresOn and coresOff set and restore Linux's core_pattern. A pipe gets
// cores whatever the processes' RLIMIT_CORE says.
const (
	coresOn = `set -e
mkdir -p -m 700 "$1"
case "$(cat ` + corePattern + `)" in "|` + linHelperDir + `/"*) ;; *) cat ` + corePattern + ` > ` + linHelperDir + `/core_pattern.old;; esac
echo "|$2 core $1 %p %e" > ` + corePattern
	coresOff = `set -e
case "$(cat ` + corePattern + `)" in "|` + linHelperDir + `/"*) ;; *) exit 0;; esac
if [ -f ` + linHelperDir + `/core_pattern.old ]; then cat ` + linHelperDir + `/core_pattern.old > ` + corePattern + `; else echo core > ` + corePattern + `; fi`
)

const werKey = `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps`

// ProcCrashDumps turns the guest's dumps of crashing processes on or off.
// The setting lasts until the guest reboots on Linux, and stays on Windows.
func (m *Manager) ProcCrashDumps(ctx context.Context, id string, on bool) (*CrashDumps, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	g := vm.QGA()
	if vm.OS != "windows" {
		if !on {
			return &CrashDumps{Message: "kernel.core_pattern is as before; dumps already taken stay in " + linCoresDir},
				guestOK(g.Exec(ctx, "/bin/sh", []string{"-c", coresOff}, nil, 4096))
		}
		helper, err := pushHelper(ctx, vm)
		if err != nil {
			return nil, err
		}
		if err := guestOK(g.Exec(ctx, "/bin/sh", []string{"-c", coresOn, "sh", linCoresDir, helper}, nil, 4096)); err != nil {
			return nil, err
		}
		return &CrashDumps{Enabled: true, Path: linCoresDir + "/*.core", Message: "until the guest reboots; the newest 10 are kept"}, nil
	}
	reg := func(args ...string) error {
		return guestOK(g.Exec(ctx, `C:\Windows\System32\reg.exe`, args, nil, 4096))
	}
	values := [][3]string{{"DumpFolder", "REG_EXPAND_SZ", winCoresDir}, {"DumpType", "REG_DWORD", "2"}, {"DumpCount", "REG_DWORD", "10"}}
	for _, v := range values {
		if on {
			if err := reg("add", werKey, "/v", v[0], "/t", v[1], "/d", v[2], "/f"); err != nil {
				return nil, err
			}
		} else {
			_ = reg("delete", werKey, "/v", v[0], "/f") // fails when it is not set
		}
	}
	if !on {
		return &CrashDumps{Message: "dumps already taken stay in " + winCoresDir}, nil
	}
	return &CrashDumps{Enabled: true, Path: winCoresDir + `\*.dmp`, Message: "full dumps by Windows Error Reporting; the newest 10 of each program are kept"}, nil
}
