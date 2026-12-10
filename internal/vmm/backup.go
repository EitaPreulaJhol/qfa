package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// Backups (Proxmox's vzdump): a VM's disks, flattened (independent of its
// base image) and compressed, with its firmware variables and settings, in
// QFA_ROOT/backups/<vm>/<time>/. A running VM is paused only while its disk
// files are copied (crash-consistent, like a power cut); the compression
// runs afterwards. Restoring makes a new VM.

const backupsDir = "backups"

// BackupInfo describes a backup.
type BackupInfo struct {
	// ID is "<vm id>/<time>" (20060102-150405).
	ID      string    `json:"id"`
	VM      string    `json:"vm"`
	VMName  string    `json:"vm_name,omitempty"`
	Created time.Time `json:"created"`
	Mode    string    `json:"mode"` // live, suspend, stop, stopped
	// FSFrozen: live, with the guest's file systems frozen by its agent
	// at the copy's point in time (consistent, not only crash-consistent).
	FSFrozen  bool     `json:"fs_frozen,omitempty"`
	Note      string   `json:"note,omitempty"`
	Scheduled bool     `json:"scheduled,omitempty"`
	Bytes     int64    `json:"bytes"`
	Disks     []string `json:"disks"`
	// VMExists: the VM is still there (a restore makes another one).
	VMExists bool `json:"vm_exists"`
	// Meta and Image: the VM's settings and its base image's description
	// (a restore works when the image is gone).
	Meta  Meta   `json:"meta"`
	Image *Image `json:"image,omitempty"`
}

// BackupSchedule backs a VM up every Every, keeping its Keep newest
// scheduled backups.
type BackupSchedule struct {
	Every string     `json:"every"`
	Keep  int        `json:"keep"`
	Mode  string     `json:"mode,omitempty"`
	Last  *time.Time `json:"last,omitempty"`
}

// BackupOptions describe a backup.
type BackupOptions struct {
	// Mode for a running VM: "live" (default: QEMU copies the disks as
	// they were when the backup started while the VM keeps running),
	// "suspend" (paused while its files are copied) or "stop" (shut down,
	// backed up, started again).
	Mode      string
	Note      string
	scheduled bool
}

var backupIDRe = regexp.MustCompile(`^([0-9a-f]{8})/(\d{8}-\d{6})$`)

func (m *Manager) backupDir(id string) (string, error) {
	if !backupIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid backup id %q (<vm id>/<time>, from backup_list)", id)
	}
	return filepath.Join(m.cfg.Root, backupsDir, filepath.FromSlash(id)), nil
}

// Backup starts a backup task of a VM.
func (m *Manager) Backup(ctx context.Context, id string, o BackupOptions) (*Task, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	switch {
	case vm.RR != "":
		return nil, fmt.Errorf("a %s VM cannot be backed up", vm.RR)
	case vm.ISO != "":
		return nil, errors.New("an ISO install VM cannot be backed up: deploy it first")
	case o.Mode == "":
		o.Mode = "live"
	case !validBackupMode(o.Mode):
		return nil, errors.New("mode must be live, suspend or stop")
	}
	if len(o.Note) > 1024 {
		return nil, errors.New("notes are up to 1 KiB")
	}
	title := "Backup of " + firstNonEmpty(vm.Name, vm.ID)
	return m.StartTask(ctx, "backup", vm.ID, title, func(ctx context.Context, t *TaskRun) (any, error) {
		return m.backup(ctx, t, vm, o)
	}), nil
}

// acquireBackup waits for the backup slot (one backup or restore at a time).
func (m *Manager) acquireBackup(ctx context.Context, t *TaskRun) (func(), error) {
	select {
	case m.backupSem <- struct{}{}:
	default:
		t.setState("queued")
		t.Logf("waiting for another backup or restore to finish")
		select {
		case m.backupSem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		t.setState("running")
	}
	return func() { <-m.backupSem }, nil
}

func (m *Manager) backup(ctx context.Context, t *TaskRun, vm *VM, o BackupOptions) (*BackupInfo, error) {
	release, err := m.acquireBackup(ctx, t)
	if err != nil {
		return nil, err
	}
	defer release()
	src := filepath.Join(vm.dir, "disk")
	need := diskUsage(src)
	if img, err := m.image(ctx, vm.Image); err == nil {
		need += img.VirtualSize / 4 // the base image's data, compressed
	}
	if err := m.checkDisk(need, "a backup"); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	info := &BackupInfo{ID: vm.ID + "/" + now.Format("20060102-150405"), VM: vm.ID, Created: now, Note: o.Note, Scheduled: o.scheduled, Disks: []string{}}
	dir, _ := m.backupDir(info.ID)
	staging := filepath.Join(filepath.Dir(dir), ".staging-"+filepath.Base(dir))
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	if img, err := m.image(ctx, vm.Image); err == nil {
		info.Image = img
	} else if vm.BaseImage != nil {
		info.Image = vm.BaseImage
	}

	// 1. The disk files, consistent: the VM stopped or paused meanwhile.
	up := vm.running()
	restart := false
	switch {
	case !up:
		info.Mode = "stopped"
	case o.Mode == "live":
		info.Mode = "live"
	case o.Mode == "stop":
		info.Mode = "stop"
		t.Logf("shutting the VM down")
		if err := m.Stop(ctx, vm.ID, false); err != nil {
			return nil, fmt.Errorf("stop: %w", err)
		}
		restart = true
	default:
		info.Mode = "suspend"
	}
	if restart {
		defer func() {
			t.Logf("starting the VM again")
			if err := m.Start(context.WithoutCancel(ctx), vm.ID); err != nil {
				t.Logf("start: %v", err)
			}
		}()
	}
	if err := func() error {
		if !vm.lifecycle.TryLock() {
			return ErrBusy
		}
		defer vm.lifecycle.Unlock()
		if info.Mode == "live" {
			return liveCopy(ctx, t, vm, src, staging, &info.FSFrozen)
		}
		if info.Mode == "suspend" {
			q, err := vm.QMP()
			if err != nil {
				return err
			}
			var st struct {
				Status string `json:"status"`
			}
			_ = q.Execute(ctx, "query-status", nil, &st)
			if st.Status == "running" {
				// QEMU flushes its disks when it stops the VM.
				if err := q.Execute(ctx, "stop", nil, nil); err != nil {
					return fmt.Errorf("pause: %w", err)
				}
				t.Logf("VM paused for the copy")
				paused := time.Now()
				defer func() {
					_ = q.Execute(context.WithoutCancel(ctx), "cont", nil, nil)
					t.Logf("VM resumed (paused %.1f s)", time.Since(paused).Seconds())
				}()
			}
		}
		return copyDir(ctx, src, staging)
	}(); err != nil {
		return nil, fmt.Errorf("copy the disks: %w", err)
	}
	t.SetProgress(0.1)
	vm.mu.Lock()
	info.Meta, info.VMName = vm.Meta, vm.Name
	vm.mu.Unlock()
	info.Meta.Backup = nil

	// 2. Flatten and compress the VM's disks; the firmware's files as they are.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	fail := func(err error) (*BackupInfo, error) {
		_ = os.RemoveAll(dir)
		_ = os.Remove(filepath.Dir(dir)) // the VM's directory, if it was its first backup
		return nil, err
	}
	ents, err := os.ReadDir(staging)
	if err != nil {
		return fail(err)
	}
	var disks []string
	var total int64
	for _, e := range ents {
		name := e.Name()
		switch {
		case name == "data.qcow2" || strings.HasPrefix(name, "qfa-disk") && strings.HasSuffix(name, ".qcow2"):
			disks = append(disks, name)
			if fi, err := e.Info(); err == nil {
				total += fi.Size()
			}
			// A fork's layers sit beside its disk: point the copy at them.
			if b, err := qcow2Backing(ctx, filepath.Join(staging, name)); err == nil && strings.HasPrefix(b, "/storage/") {
				if out, err := exec.CommandContext(ctx, "qemu-img", "rebase", "-u", "-F", "qcow2", "-b", filepath.Join(staging, filepath.Base(b)), filepath.Join(staging, name)).CombinedOutput(); err != nil {
					return fail(fmt.Errorf("rebase %s: %v: %s", name, err, out))
				}
			}
		case strings.HasSuffix(name, ".qcow2"), strings.HasSuffix(name, ".mac"):
		default:
			if err := copyFile(filepath.Join(dir, name), filepath.Join(staging, name)); err != nil {
				return fail(err)
			}
		}
	}
	sort.Strings(disks)
	done := 0.1
	for _, name := range disks {
		fi, _ := os.Stat(filepath.Join(staging, name))
		share := 0.9 / float64(len(disks))
		if total > 0 && fi != nil {
			share = 0.9 * float64(fi.Size()) / float64(total)
		}
		t.Logf("compressing %s", name)
		if err := qemuImg(ctx, t, done, done+share, "convert", "-p", "-c", "-O", "qcow2", filepath.Join(staging, name), filepath.Join(dir, name)); err != nil {
			return fail(err)
		}
		done += share
		info.Disks = append(info.Disks, name)
	}
	info.Bytes = diskUsage(dir)
	b, _ := json.MarshalIndent(info, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "backup.json"), append(b, '\n'), 0o644); err != nil {
		return fail(err)
	}
	t.Logf("backup %s: %s", info.ID, fmtSize(info.Bytes))
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "backup", Source: "qfa", Detail: fmt.Sprintf("backup %s (%s, %s)", info.ID, info.Mode, fmtSize(info.Bytes))})
	if o.scheduled {
		m.pruneBackups(vm, t)
	}
	info.VMExists = true
	return info, nil
}

// copyDir copies a VM's disk files (sparse; cheap clones where the
// filesystem has them).
func copyDir(ctx context.Context, src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if out, err := exec.CommandContext(ctx, "cp", "--sparse=always", "--reflink=auto", filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())).CombinedOutput(); err != nil {
			return fmt.Errorf("copy %s: %v: %s", e.Name(), err, out)
		}
	}
	return nil
}

func fmtSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", n>>10)
}

// Backups lists the backups (vm: of that VM only), newest first.
func (m *Manager) Backups(vm string) ([]BackupInfo, error) {
	root := filepath.Join(m.cfg.Root, backupsDir)
	pattern := filepath.Join(root, "*", "*", "backup.json")
	if vm != "" {
		if !idRe.MatchString(vm) {
			return nil, fmt.Errorf("invalid VM id %q", vm)
		}
		pattern = filepath.Join(root, vm, "*", "backup.json")
	}
	files, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	out := []BackupInfo{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var info BackupInfo
		if json.Unmarshal(b, &info) != nil {
			continue
		}
		_, err = m.Get(info.VM)
		info.VMExists = err == nil
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// DeleteBackup deletes a backup.
func (m *Manager) DeleteBackup(id string) error {
	dir, err := m.backupDir(id)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "backup.json")); err != nil {
		return fmt.Errorf("no backup %q", id)
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	_ = os.Remove(filepath.Dir(dir)) // the VM's directory, once empty
	return nil
}

// pruneBackups keeps a VM's Keep newest scheduled backups.
func (m *Manager) pruneBackups(vm *VM, t *TaskRun) {
	vm.mu.Lock()
	s := vm.Backup
	vm.mu.Unlock()
	if s == nil || s.Keep <= 0 {
		return
	}
	list, err := m.Backups(vm.ID)
	if err != nil {
		return
	}
	n := 0
	for _, b := range list {
		if !b.Scheduled {
			continue
		}
		if n++; n > s.Keep {
			if err := m.DeleteBackup(b.ID); err == nil {
				t.Logf("pruned %s (keeping %d scheduled backups)", b.ID, s.Keep)
			}
		}
	}
}

// RestoreOptions describe the VM a backup is restored to.
type RestoreOptions struct {
	Name   string
	TTL    time.Duration
	Pinned bool
	// SameIdentity: the VM keeps the backed-up VM's identity (MACs, a
	// stealth VM's serial numbers; Windows activation may depend on them).
	// Not while that VM exists.
	SameIdentity bool
}

// Restore starts a task making a new VM from a backup.
func (m *Manager) Restore(ctx context.Context, id string, r RestoreOptions) (*Task, error) {
	dir, err := m.backupDir(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "backup.json"))
	if err != nil {
		return nil, fmt.Errorf("no backup %q", id)
	}
	var info BackupInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, fmt.Errorf("backup %s: %w", id, err)
	}
	if r.SameIdentity {
		if _, err := m.Get(info.VM); err == nil {
			return nil, fmt.Errorf("VM %s still exists: two VMs with one identity would clash; destroy it first or restore with a new identity", info.VM)
		}
	}
	title := "Restore of " + firstNonEmpty(info.VMName, info.VM) + " (" + info.Created.Format("2006-01-02 15:04") + ")"
	return m.StartTask(ctx, "restore", info.VM, title, func(ctx context.Context, t *TaskRun) (any, error) {
		release, err := m.acquireBackup(ctx, t)
		if err != nil {
			return nil, err
		}
		defer release()
		o := optionsFromMeta(info.Meta)
		o.Name, o.TTL, o.Pinned = r.Name, r.TTL, r.Pinned
		if o.Name == "" {
			o.Name = firstNonEmpty(info.VMName, info.VM) + "-restored"
		}
		o.macOf = ""
		if r.SameIdentity {
			o.macOf = firstNonEmpty(info.Meta.MACOf, info.VM)
		}
		if _, err := m.image(ctx, o.Image); err != nil {
			if info.Image == nil {
				return nil, fmt.Errorf("the backup's image %q is gone and the backup does not describe it", o.Image)
			}
			img := *info.Image
			o.baseImage = &img
			t.Logf("image %s is gone: the restored VM keeps its description (the disks do not need it)", o.Image)
		}
		if err := m.portsFree("", o.Ports); err != nil {
			t.Logf("no forwarded ports: %v", err)
			o.Ports = nil
		}
		o.clone = &cloneSpec{of: "backup " + id, dir: dir}
		t.Logf("restoring %s", strings.Join(info.Disks, ", "))
		t.SetProgress(0.05)
		vm, err := m.Create(ctx, o)
		if err != nil {
			return nil, err
		}
		vm.mu.Lock()
		vm.Notes, vm.Tags = info.Meta.Notes, append([]string(nil), info.Meta.Tags...)
		vm.mu.Unlock()
		_ = vm.saveMeta()
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "restored", Source: "qfa", Detail: "from backup " + id})
		t.Logf("VM %s created", vm.ID)
		return vm.Meta, nil
	}), nil
}

// SetBackupSchedule sets (nil: removes) a VM's backup schedule.
func (m *Manager) SetBackupSchedule(id string, s *BackupSchedule) (*VM, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if s != nil {
		d, err := ParseDuration(s.Every)
		if err != nil {
			return nil, fmt.Errorf("every: %w", err)
		}
		if d < time.Hour {
			return nil, errors.New("every: at least 1h")
		}
		if s.Keep < 1 || s.Keep > 100 {
			return nil, errors.New("keep: 1 to 100")
		}
		if s.Mode == "" {
			s.Mode = "live"
		}
		if !validBackupMode(s.Mode) {
			return nil, errors.New("mode must be live, suspend or stop")
		}
		if vm.ISO != "" || vm.RR != "" {
			return nil, errors.New("this VM cannot be backed up")
		}
	}
	vm.mu.Lock()
	if s != nil && vm.Backup != nil {
		s.Last = vm.Backup.Last
	}
	vm.Backup = s
	vm.mu.Unlock()
	if err := vm.saveMeta(); err != nil {
		return nil, err
	}
	detail := "backup schedule removed"
	if s != nil {
		detail = fmt.Sprintf("backups every %s, keeping %d (%s)", s.Every, s.Keep, s.Mode)
	}
	vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "options", Source: "qfa", Detail: detail})
	return vm, nil
}

// BackupScheduler starts the scheduled backups that are due, every minute
// until ctx ends.
func (m *Manager) BackupScheduler(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now().UTC()
		for _, vm := range m.List() {
			vm.mu.Lock()
			var s BackupSchedule
			due := false
			if vm.Backup != nil {
				s = *vm.Backup
				d, err := ParseDuration(s.Every)
				due = err == nil && (s.Last == nil || now.Sub(*s.Last) >= d)
			}
			vm.mu.Unlock()
			// Not over another of the VM's tasks (a backup still running).
			if !due || len(m.Tasks(vm.ID, true, 0)) > 0 {
				continue
			}
			vm.mu.Lock()
			if vm.Backup != nil {
				vm.Backup.Last = &now
			}
			vm.mu.Unlock()
			_ = vm.saveMeta()
			if _, err := m.Backup(ctx, vm.ID, BackupOptions{Mode: s.Mode, Note: "scheduled", scheduled: true}); err != nil {
				vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "backup_failed", Source: "qfa", Detail: err.Error()})
			}
		}
	}
}

func validBackupMode(m string) bool { return m == "live" || m == "suspend" || m == "stop" }

// liveCopy copies a running VM's disks without pausing it: QEMU's
// blockdev-backup (sync=full, all disks in one transaction: one point in
// time) writes each disk as it was when the backup started into a file
// beside it, while the guest keeps writing. With a guest agent, the
// guest's file systems are frozen (guest-fsfreeze: flushed, writes held;
// VSS on Windows) only while the copy's point in time is taken, so the
// copy is consistent; without one, crash-consistent, as the suspend mode.
// The other files (firmware variables) are copied as they are. The copies
// end up in staging under the disks' names.
func liveCopy(ctx context.Context, t *TaskRun, vm *VM, src, staging string, frozen *bool) error {
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	_, blk, err := vm.snapshotNodes(ctx)
	if err != nil {
		return err
	}
	type target struct{ node, name, tmp, tnode string }
	var tg []target
	cleanup := func() {
		for _, x := range tg {
			_ = q.Execute(context.WithoutCancel(ctx), "blockdev-del", map[string]any{"node-name": x.tnode}, nil)
			_ = os.Remove(x.tmp)
		}
	}
	defer cleanup()
	stamp := time.Now().UnixNano()
	for i, b := range blk {
		if b.Inserted == nil || b.Inserted.RO || !strings.HasSuffix(b.Inserted.File, ".qcow2") || !strings.HasPrefix(b.Inserted.File, "/storage/") {
			continue
		}
		name := filepath.Base(b.Inserted.File)
		host := filepath.Join(src, name)
		var info struct {
			Size int64 `json:"virtual-size"`
		}
		out, err := exec.CommandContext(ctx, "qemu-img", "info", "-U", "--output=json", host).Output()
		if err != nil || json.Unmarshal(out, &info) != nil {
			return fmt.Errorf("qemu-img info %s: %v", name, err)
		}
		tmpName := fmt.Sprintf(".qfabackup-%d-%s", stamp, name)
		x := target{node: b.Inserted.NodeName, name: name, tmp: filepath.Join(src, tmpName), tnode: fmt.Sprintf("qfabk%d", i)}
		if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-q", "-f", "qcow2", x.tmp, strconv.FormatInt(info.Size, 10)).CombinedOutput(); err != nil {
			return fmt.Errorf("qemu-img create: %v: %s", err, out)
		}
		_ = os.Chmod(x.tmp, 0o666)
		tg = append(tg, x)
		if err := q.Execute(ctx, "blockdev-add", map[string]any{
			"driver": "qcow2", "node-name": x.tnode,
			"file": map[string]any{"driver": "file", "filename": "/storage/" + tmpName},
		}, nil); err != nil {
			tg = tg[:len(tg)-1]
			_ = os.Remove(x.tmp)
			return fmt.Errorf("open the backup target: %w", err)
		}
	}
	if len(tg) == 0 {
		return errors.New("no disk to back up")
	}
	var actions []map[string]any
	jobs := map[string]string{}
	for _, x := range tg {
		id := "qfa-backup-" + x.tnode
		jobs[id] = x.name
		actions = append(actions, map[string]any{"type": "blockdev-backup", "data": map[string]any{
			"job-id": id, "device": x.node, "target": x.tnode, "sync": "full", "auto-dismiss": false,
		}})
	}
	thaw := freezeGuest(ctx, t, vm, frozen)
	t.Logf("copying %d disk(s) while the VM runs", len(tg))
	start := time.Now()
	err = q.Execute(ctx, "transaction", map[string]any{"actions": actions}, nil)
	thaw() // the copy's point in time is set: the guest may write again
	if err != nil {
		return fmt.Errorf("start the copy: %w", err)
	}
	cancelJobs := func() {
		for id := range jobs {
			_ = q.Execute(context.WithoutCancel(ctx), "block-job-cancel", map[string]any{"device": id, "force": true}, nil)
		}
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for len(jobs) > 0 {
		select {
		case <-ctx.Done():
			cancelJobs()
			return ctx.Err()
		case <-tick.C:
		}
		var list []struct {
			ID      string `json:"id"`
			Status  string `json:"status"`
			Error   string `json:"error"`
			Current int64  `json:"current-progress"`
			Total   int64  `json:"total-progress"`
		}
		if err := q.Execute(ctx, "query-jobs", nil, &list); err != nil {
			cancelJobs()
			return err
		}
		var cur, tot int64
		for _, j := range list {
			if _, ok := jobs[j.ID]; !ok {
				continue
			}
			cur, tot = cur+j.Current, tot+j.Total
			if j.Status == "concluded" {
				_ = q.Execute(ctx, "job-dismiss", map[string]any{"id": j.ID}, nil)
				if j.Error != "" {
					cancelJobs()
					return fmt.Errorf("copy %s: %s", jobs[j.ID], j.Error)
				}
				delete(jobs, j.ID)
			}
		}
		if tot > 0 {
			t.SetProgress(0.1 * float64(cur) / float64(tot))
		}
	}
	t.Logf("disks copied in %.1f s, the VM running", time.Since(start).Seconds())
	for _, x := range tg {
		_ = q.Execute(context.WithoutCancel(ctx), "blockdev-del", map[string]any{"node-name": x.tnode}, nil)
		if err := os.Rename(x.tmp, filepath.Join(staging, x.name)); err != nil {
			return err
		}
	}
	tg = nil
	// The rest (UEFI variables, markers) as files.
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(n, ".") || strings.HasSuffix(n, ".qcow2") {
			continue
		}
		if err := copyFile(filepath.Join(staging, n), filepath.Join(src, n)); err != nil {
			return err
		}
	}
	return nil
}

// freezeGuest freezes the guest's file systems through its agent, if it
// answers; the returned func thaws them. Failing that, the backup goes on
// crash-consistent.
func freezeGuest(ctx context.Context, t *TaskRun, vm *VM, frozen *bool) func() {
	g := vm.QGA()
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	err := g.Ping(pctx)
	cancel()
	if err != nil {
		t.Logf("no guest agent: the copy is crash-consistent (like a power cut)")
		return func() {}
	}
	fctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	var n int
	err = g.Call(fctx, "guest-fsfreeze-freeze", nil, &n)
	cancel()
	if err != nil {
		t.Logf("the guest agent could not freeze the file systems (%v): the copy is crash-consistent", err)
		// A failed freeze may have frozen some: thaw them.
		tctx, c := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		_ = g.Call(tctx, "guest-fsfreeze-thaw", nil, nil)
		c()
		return func() {}
	}
	start := time.Now()
	*frozen = true
	t.Logf("guest file systems frozen (%d)", n)
	return func() {
		tctx, c := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer c()
		var m int
		if err := g.Call(tctx, "guest-fsfreeze-thaw", nil, &m); err != nil {
			t.Logf("thaw: %v", err)
			return
		}
		t.Logf("guest file systems thawed after %d ms", time.Since(start).Milliseconds())
	}
}
