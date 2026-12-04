package vmm

// Crash dump analysis: QEMU writes a Windows crash dump of the target
// (dump-guest-memory, format win-dmp) from outside the guest; qfa wraps it
// in a one-file exFAT disk image (internal/exfat: metadata plus one in-kernel
// copy) and hot-plugs that into the debugger VM, where kd.exe opens it
// (kd -z) and reads only the pages it needs. If hot-plug fails, the dump is
// copied over the file port instead (~1 min per 4 GB). No debug link is involved, so it works on a VM that bugchecked
// without a debugger, and kd reads memory at disk speed instead of through
// kdcom/KDNET.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
	"qfa/internal/exfat"
	"qfa/internal/qga"
	"qfa/internal/symcache"
)

// KDDumpOptions configures KDDump.
type KDDumpOptions struct {
	DebuggerVM  string
	SymbolPath  string   // default: qfa's symbol cache
	SymbolFiles []string // driver PDBs, as in KDAttachOptions
	Wait        time.Duration
}

// KDDumpResult is kd's state after opening the dump.
type KDDumpResult struct {
	KDResult
	DumpFile  string  `json:"dump_file"`
	DumpBytes int64   `json:"dump_bytes"`
	DumpSecs  float64 `json:"dump_seconds"`
	Delivery  string  `json:"delivery"` // disk (hot-plugged) | copy (file port)
	OpenSecs  float64 `json:"open_seconds"`
	// BugcheckCPU is the processor kd was switched to: the one whose thread
	// called KeBugCheckEx. QEMU's dump opens on CPU 0, which on a
	// multiprocessor guest is usually frozen in the bugcheck NMI.
	BugcheckCPU *int `json:"bugcheck_cpu,omitempty"`
	// BugcheckStack is that thread's stack with source lines. For bugchecks
	// without an exception context (0xC1, 0xC4, 0xD6: Driver Verifier's)
	// !analyze takes the dump's event thread, on CPU 0, and blames the wrong
	// code; the culprit is the frame below KeBugCheckEx here.
	BugcheckStack string `json:"bugcheck_stack,omitempty"`
}

// KDDump writes a crash dump of a Windows VM and opens it with kd in the
// debugger VM. The kd session belongs to the target (kd_command,
// kd_detach), but never touches it: the target keeps running, or stays
// paused/bugchecked, and may be restored from a snapshot meanwhile.
func (m *Manager) KDDump(ctx context.Context, targetID string, o KDDumpOptions) (*KDDumpResult, error) {
	tvm, dvm, err := m.kdVMs(targetID, o.DebuggerVM)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dvm.RunDir(), "files.sock")); err != nil {
		return nil, fmt.Errorf("debugger VM %s has no file port (created by an older qfa); create a new debugger VM", dvm.ID)
	}
	if o.Wait <= 0 {
		o.Wait = 10 * time.Minute
	}
	// Prepare the debugger VM first: right after the dump is written, its
	// gigabytes are still being flushed, and on a slow disk the guest
	// agent's file writes (the helper, PDBs) then time out.
	tp := time.Now()
	symPath, err := m.kdPrepare(ctx, dvm, o.SymbolPath, o.SymbolFiles)
	if err != nil {
		return nil, err
	}
	m.cfg.Log.Info("kd prepared", "vm", dvm.ID, "s", time.Since(tp).Seconds())
	file, n, d, err := m.dumpGuest(ctx, tvm, "win-dmp", ".dmp")
	if err != nil {
		return nil, err
	}
	k := &KD{DebuggerVM: dvm.ID, Transport: "dump", AttachedAt: time.Now().UTC(), DumpFile: file}
	k.broken.Store(true) // nothing runs in a dump
	start := time.Now()
	delivery := "disk"
	local, cleanup, derr := m.attachDumpDisk(ctx, dvm, file)
	var fetch []string
	if derr != nil {
		// Copy it over the file port instead; only one dump at a time.
		delivery = "copy"
		_, _ = dvm.QGA().Exec(ctx, `C:\Windows\System32\cmd.exe`,
			[]string{"/c", "(if exist " + kdDumpDir + " rmdir /s /q " + kdDumpDir + ") & mkdir " + kdDumpDir}, nil, 4096)
		local = kdDumpDir + `\` + filepath.Base(file)
		fetch = []string{"dump/" + filepath.Base(file) + "=" + local}
	}
	if derr == nil {
		// The dump now lives in the disk image; drop the duplicate.
		_ = os.Remove(file)
		file = filepath.Join(dvm.RunDir(), dumpDiskImage)
		k.DumpFile = file
	}
	k.cleanup = cleanup
	if err := m.kdStart(ctx, tvm, dvm, k, []string{"-z", local, "-y", symPath}, fetch); err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, o.Wait)
	defer cancel()
	k.cmdmu.Lock()
	res := m.kdWait(wctx, k, kdDumpOpenedRe)
	k.cmdmu.Unlock()
	out := &KDDumpResult{KDResult: *res, DumpFile: file, DumpBytes: n, DumpSecs: d.Seconds(),
		OpenSecs: time.Since(start).Seconds(), Delivery: delivery}
	if derr != nil {
		out.Message = "dump disk unavailable (" + derr.Error() + "); copied over the file port. "
	}
	switch {
	case k.broken.Load() && kdPromptRe.MatchString(res.Output+" "): // kdWait trims the prompt's space
		out.State = "broken"
		if cpu, stack, err := m.kdSelectBugcheckCPU(ctx, targetID); err == nil && cpu >= 0 {
			out.BugcheckCPU, out.BugcheckStack = &cpu, stack
		}
	case kdDumpFailedRe.MatchString(res.Output):
		_, _ = m.KDDetach(ctx, targetID)
		out.State = "closed"
		out.Message += "kd could not open the dump; see output"
	default:
		out.State = "loading"
		out.Message += "kd is still loading the dump; call kd_command with an empty command to wait for the prompt"
	}
	return out, nil
}

// dumpGuest writes a win-dmp of vm into its run dir, replacing the previous
// one (a dump is as large as the VM's RAM).
// dumpGuest has QEMU write the guest's memory to run/dumps/<timestamp><ext>
// in format ("win-dmp" or "elf"), replacing earlier dumps of the VM.
func (m *Manager) dumpGuest(ctx context.Context, vm *VM, format, ext string) (string, int64, time.Duration, error) {
	q, err := vm.QMP()
	if err != nil {
		return "", 0, 0, err
	}
	if err := m.checkDisk(vm.ramBytes(), "the memory dump"); err != nil {
		return "", 0, 0, err
	}
	dir := filepath.Join(vm.RunDir(), "dumps")
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", 0, 0, err
	}
	name := time.Now().UTC().Format("20060102T150405") + ext
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	err = q.Execute(dctx, "dump-guest-memory", map[string]any{
		"paging": false, "protocol": "file:" + runInGuest + "/dumps/" + name, "format": format,
	}, nil)
	if err != nil {
		_ = os.RemoveAll(dir)
		msg := err.Error()
		if format == "win-dmp" && (strings.Contains(msg, "vmcoreinfo") || strings.Contains(msg, "header")) {
			return "", 0, 0, fmt.Errorf("%w (needs the VM's vmcoreinfo device, added to VMs created by this qfa version, and the guest's fwcfg driver from the virtio-win guest tools)", err)
		}
		return "", 0, 0, err
	}
	d := time.Since(start)
	file := filepath.Join(dir, name)
	st, err := os.Stat(file)
	if err != nil {
		return "", 0, 0, err
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "dump_written", Source: "qfa",
		Detail: fmt.Sprintf("%s (%d MiB in %s)", name, st.Size()>>20, d.Round(time.Millisecond))})
	return file, st.Size(), d, nil
}

// kdDumpOpenedRe ends the wait for kd to open a dump: its prompt, or a
// failure of the helper or of kd.
var (
	kdDumpFailedRe = regexp.MustCompile(`\[qfa-winhelper\] (?:debugger exited|fetch \S+: |cannot start)`)
	kdDumpOpenedRe = regexp.MustCompile(kdPromptRe.String() + "|" + kdDumpFailedRe.String())
)

// SymCacheStats describes the persistent symbol cache.
func (m *Manager) SymCacheStats() (*symcache.Stats, error) {
	if m.cfg.SymCache == nil {
		return nil, errors.New("no symbol cache configured")
	}
	st := m.cfg.SymCache.Stats()
	return &st, nil
}

const (
	dumpDiskNode  = "qfadump"
	dumpDiskDev   = "qfadumpdev"
	dumpDiskLabel = "QFADUMP"
	dumpDiskImage = "dump.img"
)

// attachDumpDisk wraps the dump in an exFAT disk image in the debugger VM's
// run dir, hot-plugs it on the VM's qfascsi controller and returns the
// dump's path in the guest and a function that unplugs and deletes it.
func (m *Manager) attachDumpDisk(ctx context.Context, dvm *VM, dump string) (string, func(), error) {
	q, err := dvm.QMP()
	if err != nil {
		return "", nil, err
	}
	detachDumpDisk(ctx, dvm) // a leftover from an earlier session
	img := filepath.Join(dvm.RunDir(), dumpDiskImage)
	t0 := time.Now()
	if err := writeDumpImage(img, dump); err != nil {
		os.Remove(img)
		return "", nil, fmt.Errorf("dump disk image: %w", err)
	}
	if err := q.Execute(ctx, "blockdev-add", map[string]any{
		"driver": "raw", "node-name": dumpDiskNode, "read-only": true,
		"file": map[string]any{"driver": "file", "filename": runInGuest + "/" + dumpDiskImage, "read-only": true},
	}, nil); err != nil {
		os.Remove(img)
		return "", nil, err
	}
	if err := q.Execute(ctx, "device_add", map[string]any{
		"driver": "scsi-hd", "id": dumpDiskDev, "bus": "qfascsi.0", "drive": dumpDiskNode, "serial": dumpDiskLabel,
	}, nil); err != nil {
		detachDumpDisk(ctx, dvm)
		return "", nil, err
	}
	t1 := time.Now()
	cleanup := func() { detachDumpDisk(context.Background(), dvm) }
	// Windows mounts the new disk by itself. DriveInfo is cheap; the
	// storage cmdlets (Get-Volume...) go through a WMI provider that can
	// take minutes after a disk was unplugged, so they only run once, to
	// bring the disk online if the SAN policy left it offline.
	script := fmt.Sprintf(`$ErrorActionPreference='SilentlyContinue'
for ($i = 0; $i -lt 240; $i++) {
  $d = [System.IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.VolumeLabel -eq '%[1]s' } | Select-Object -First 1
  if ($d) { Write-Output $d.Name.TrimEnd('\'); exit 0 }
  if ($i -eq 20) { Get-Disk | Where-Object { $_.SerialNumber -like '%[1]s*' -and $_.IsOffline } | Set-Disk -IsOffline $false }
  Start-Sleep -Milliseconds 250
}
exit 1`, dumpDiskLabel)
	mount := func() (*qga.ExecResult, error) {
		mctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		return dvm.QGA().Exec(mctx, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			[]string{"-NoProfile", "-NonInteractive", "-Command", script}, nil, 4096)
	}
	res, err := mount()
	// The agent stalls for a minute at a time while the host is busy with
	// the dump: wait for it and try again rather than fall back to copying
	// gigabytes over the file port.
	for try, until := 0, time.Now().Add(5*time.Minute); err != nil && try < 3 && time.Now().Before(until); try++ {
		var qerr *qga.Error
		if errors.As(err, &qerr) || waitAgent(ctx, dvm, time.Until(until)) != nil {
			break
		}
		res, err = mount()
	}
	if err != nil || res.ExitCode == nil || *res.ExitCode != 0 {
		cleanup()
		if err == nil {
			err = fmt.Errorf("the guest did not mount the dump disk: %s", res.Stdout+res.Stderr)
		}
		return "", nil, err
	}
	m.cfg.Log.Info("dump disk attached", "vm", dvm.ID, "image_s", t1.Sub(t0).Seconds(), "mount_s", time.Since(t1).Seconds())
	return strings.TrimSpace(res.Stdout) + `\` + filepath.Base(dump), cleanup, nil
}

// writeDumpImage builds the exFAT image around the dump; the data is copied
// in the kernel (copy_file_range) when both files share a filesystem.
func writeDumpImage(img, dump string) error {
	src, err := os.Open(dump)
	if err != nil {
		return err
	}
	defer src.Close()
	st, err := src.Stat()
	if err != nil {
		return err
	}
	dst, err := os.Create(img)
	if err != nil {
		return err
	}
	l, err := exfat.Write(dst, dumpDiskLabel, filepath.Base(dump), st.Size(), st.ModTime())
	if err == nil {
		_, err = dst.Seek(l.DataOffset, io.SeekStart)
	}
	if err == nil {
		_, err = io.Copy(dst, src)
	}
	if err == nil {
		err = dst.Truncate(l.DiskSize)
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	return err
}

// detachDumpDisk unplugs the dump disk, if any, and deletes its image.
func detachDumpDisk(ctx context.Context, dvm *VM) {
	if q, err := dvm.QMP(); err == nil {
		if q.Execute(ctx, "device_del", map[string]any{"id": dumpDiskDev}, nil) == nil {
			// SCSI unplug completes without the guest; give QEMU a moment.
			for i := 0; i < 20; i++ {
				if q.Execute(ctx, "blockdev-del", map[string]any{"node-name": dumpDiskNode}, nil) == nil {
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
		} else {
			_ = q.Execute(ctx, "blockdev-del", map[string]any{"node-name": dumpDiskNode}, nil)
		}
	}
	_ = os.Remove(filepath.Join(dvm.RunDir(), dumpDiskImage))
}

var (
	kdRunningCPURe     = regexp.MustCompile(`(?m)^\s*(\d+)\s+[0-9a-f]{16}\s+[0-9a-f]{16}`)
	kdKeBugCheckRe     = regexp.MustCompile(`nt!KeBugCheck(Ex|2)?\+`)
	kdTrailingPromptRe = regexp.MustCompile(`\n?\d*:? ?kd>\s*$`)
)

// bugcheckCPU finds, in "!running -t" output, the processor whose stack
// went through KeBugCheck; -1 if none did.
func bugcheckCPU(out string) int {
	locs := kdRunningCPURe.FindAllStringSubmatchIndex(out, -1)
	for i, loc := range locs {
		end := len(out)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if kdKeBugCheckRe.MatchString(out[loc[1]:end]) {
			n, err := strconv.Atoi(out[loc[2]:loc[3]])
			if err == nil {
				return n
			}
		}
	}
	return -1
}

// kdSelectBugcheckCPU switches the dump's kd session to the processor that
// bugchecked, before anything runs !analyze (which caches its result).
func (m *Manager) kdSelectBugcheckCPU(ctx context.Context, targetID string) (int, string, error) {
	r, err := m.KDCommand(ctx, targetID, "!running -t", 2*time.Minute)
	if err != nil {
		return -1, "", err
	}
	cpu := bugcheckCPU(r.Output)
	if cpu < 0 {
		return cpu, "", nil
	}
	r, err = m.KDCommand(ctx, targetID, fmt.Sprintf("~%ds; .lines -e; k 40", cpu), 2*time.Minute)
	if err != nil {
		return cpu, "", err
	}
	return cpu, strings.TrimSpace(kdTrailingPromptRe.ReplaceAllString(r.Output, "")), nil
}
