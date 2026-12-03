package vmm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Deterministic record/replay ("forensic mode"). A recording VM runs under
// TCG with an instruction counter (-icount) and QEMU logs every
// non-deterministic input (interrupt timing, disk completions through
// blkreplay, serial and guest-agent bytes, clock reads) to run/replay.bin.
// A replay VM re-executes the same instructions from a snapshot taken when
// recording started, getting its inputs from the log: the guest does
// exactly what it did, as many times as needed, and gdb can step and
// continue backwards (reverse-stepi, reverse-continue) since QEMU replays
// forward from the snapshot to any earlier instruction.
//
// qfa writes the QEMU command line itself for these VMs (qemux's devices,
// e.g. USB, virtio-rng fed by /dev/urandom and iothreads, cannot be
// recorded): a Linux guest booting a qfa kernel build, one vCPU (QEMU
// refuses record/replay with several), virtio-scsi disk, serial console,
// gdbstub, no network. The guest agent talks over a second ISA serial port
// (ttyS1): any virtio-serial port makes the replay diverge at its first
// instructions, while serial ports are recorded. Since the guest's
// qemu-guest-agent service waits for the virtio port, qfa starts qemu-ga
// on ttyS1 from the serial console once the shell is up; being console
// input, that is recorded and replayed too.

const (
	rrLogFile  = "replay.bin"
	rrSnapshot = "init"
)

// replaySpec makes Create build a replay VM of a recording.
type replaySpec struct {
	of   string
	disk string // host path of the recording's overlay (holds snapshot "init")
	log  string // host path of its replay.bin
}

// rrCommand is the QEMU command line of a recording ("record") or replay
// ("replay") VM. Replay VMs start paused, so a debugger can attach before
// the first instruction.
func rrCommand(mode string, o CreateOptions) []string {
	args := []string{"qemu-system-x86_64",
		"-nodefaults", "-display", "none", "-net", "none",
		"-machine", "q35,graphics=off,vmport=off,hpet=off",
		"-accel", "tcg,thread=single",
		// qemu64 has no RDRAND/RDSEED, whose results would not be logged.
		"-cpu", "qemu64",
		"-smp", "1", "-m", o.RAM,
		"-icount", "shift=auto,rr=" + mode + ",rrfile=" + runInGuest + "/" + rrLogFile + ",rrsnapshot=" + rrSnapshot,
		"-readconfig", runInGuest + "/kernel.cfg",
		"-drive", "file=/storage/data.qcow2,if=none,id=img-direct,format=qcow2",
		"-drive", "driver=blkreplay,if=none,image=img-direct,id=img-blkreplay",
		"-device", "virtio-scsi-pci,id=scsi0",
		"-device", "scsi-hd,drive=img-blkreplay,bus=scsi0.0",
		"-qmp", "unix:" + runInGuest + "/qmp.sock,server=on,wait=off",
		"-serial", "unix:" + runInGuest + "/serial.sock,server=on,wait=off",
		"-device", "isa-serial,chardev=qga0,index=1",
		"-gdb", "unix:" + runInGuest + "/gdb.sock,server=on,wait=off",
		"-device", "pvpanic", "-action", "panic=pause",
		"-device", "vmcoreinfo",
	}
	// The agent's port: a socket while recording. When replaying, a file:
	// the UART only drains when its backend takes the bytes, and with no
	// agent client on the socket the guest's timing would differ from the
	// recording and the replay would stall (the guest's input comes from
	// the log anyway, so the agent cannot be used there).
	qga := "socket,path=" + runInGuest + "/qga.sock,server=on,wait=off,id=qga0"
	if mode == "replay" {
		qga = "file,path=" + runInGuest + "/qga-replay.out,id=qga0"
		args = append(args, "-S")
	}
	return append(args, "-chardev", qga)
}

// ReplayResult reports vm_replay.
type ReplayResult struct {
	Replay    string `json:"replay_vm"`
	LogBytes  int64  `json:"log_bytes"`
	Recording string `json:"recording_state"`
	Note      string `json:"note"`
}

// Replay ends a recording (QEMU completes the log when it exits) and
// creates a VM replaying it, paused before the first replayed instruction.
// The recording VM stays (stopped) so it can be replayed again.
func (m *Manager) Replay(ctx context.Context, id, name string) (*ReplayResult, error) {
	src, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if src.RR != "record" {
		return nil, errors.New("not a recording VM (create one with vm_create record=true)")
	}
	res := &ReplayResult{Recording: "stopped"}
	if q, err := src.QMP(); err == nil {
		_ = q.Execute(ctx, "quit", nil, nil)
		res.Recording = "ended now"
	}
	// Wait for QEMU to exit, so the log is complete.
	deadline := time.Now().Add(2 * time.Minute)
	for {
		st, err := m.cfg.Docker.Inspect(ctx, src.ContainerID)
		if err != nil || !st.Running {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the recording VM did not exit")
		}
		time.Sleep(500 * time.Millisecond)
	}
	logPath := filepath.Join(src.RunDir(), rrLogFile)
	st, err := os.Stat(logPath)
	if err != nil {
		return nil, fmt.Errorf("no replay log: %w", err)
	}
	res.LogBytes = st.Size()
	if name == "" {
		name = firstNonEmpty(src.Name, src.ID) + "-replay"
	}
	vm, err := m.Create(ctx, CreateOptions{
		Image: src.Image, Name: name, RAM: src.RAM, CPUs: src.CPUs, DiskGiB: src.DiskGiB,
		Kernel: src.Kernel, kernelCmdline: src.KernelAppend,
		replay: &replaySpec{of: src.ID, disk: filepath.Join(src.dir, "disk", "data.qcow2"), log: logPath},
	})
	if err != nil {
		return nil, err
	}
	res.Replay = vm.ID
	res.Note = "paused before the first replayed instruction: dbg_attach, set breakpoints, then dbg_continue; " +
		"dbg_command 'reverse-continue' / 'reverse-stepi' runs backwards (to a breakpoint or watchpoint). " +
		"Guest input (guest_exec, serial_send) is ignored: the guest replays the recorded run. The replay ends where the recording ended."
	return res, nil
}

func copyFile(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// rrRefuse is the error for operations a record/replay VM cannot do.
func rrRefuse(vm *VM, what string) error {
	if vm.RR == "" {
		return nil
	}
	return fmt.Errorf("%s is not available on a %s VM (it would break the deterministic log)", what, vm.RR)
}

// rrShellRe is a root shell prompt on the serial console (images with
// serial autologin, like debian12-dbg).
var rrShellRe = regexp.MustCompile(`(?m)# $`)

// startRecordedAgent starts qemu-ga on ttyS1 from the serial console of a
// recording VM once the guest's shell is up. The command is typed slowly:
// the emulated UART has a 16-byte FIFO and a guest under TCG drains it
// slowly ("input overrun").
func startRecordedAgent(vm *VM) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	con, err := vm.Console()
	if err != nil {
		return
	}
	if _, _, err := con.WaitFor(ctx, 0, rrShellRe); err != nil {
		vm.log.Warn("record: no shell prompt on the serial console; guest agent not started", "err", err)
		return
	}
	for attempt := 0; attempt < 3; attempt++ {
		cur := con.End()
		typeSlowly(ctx, con, "\x15qemu-ga -m isa-serial -p /dev/ttyS1 -d\n") // ^U: discard a partial line
		wctx, wcancel := context.WithTimeout(ctx, 2*time.Minute)
		_, _, _ = con.WaitFor(wctx, cur, rrShellRe)
		wcancel()
		if waitAgent(ctx, vm, time.Minute) == nil {
			vm.log.Info("record: guest agent started on ttyS1")
			return
		}
	}
	vm.log.Warn("record: the guest agent did not come up on ttyS1")
}

func typeSlowly(ctx context.Context, con interface{ Write([]byte) error }, s string) {
	for i := 0; i < len(s); i += 4 {
		j := min(i+4, len(s))
		_ = con.Write([]byte(s[i:j]))
		select {
		case <-ctx.Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
}
