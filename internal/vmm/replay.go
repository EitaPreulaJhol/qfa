package vmm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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
// gdbstub, no network. Only character devices declared with -serial are
// recorded (input from any other one makes the replay diverge), and a UART
// fed from the log gets its input in bursts with no flow control, overrunning
// its 16-byte FIFO (about 80 bytes/s get through). So the guest agent's
// chardev is the fifth -serial ("serial4"): q35 attaches only the first four
// to ISA UARTs, which leaves it free for a virtio-serial port, recorded and
// flow-controlled. The guest's qemu-guest-agent service starts by itself.

const (
	rrLogFile   = "replay.bin"
	rrSnapshot  = "init"
	rrAgentPipe = "qga" // FIFOs qga.in and qga.out in the run dir
	// rrSeekSnapshot is saved by a replay VM at its first instruction, for
	// reverse execution.
	rrSeekSnapshot = "rrstart"
)

// replaySpec makes Create build a replay VM of a recording.
type replaySpec struct {
	of   string
	disk string // host path of the recording's overlay (holds snapshot "init")
	log  string // host path of its replay.bin
}

// rrCommand is the container command of a recording ("record") or replay
// ("replay") VM. Replay VMs start paused, so a debugger can attach before
// the first instruction.
//
// Both runs start by loading snapshot "init": a virtio-serial port arms a
// virtual-clock timer when its state is loaded, so a recording that saved
// the snapshot (QEMU's rrsnapshot in record mode) and a replay that loads it
// would diverge at once. A recording first saves "init" from a paused QEMU
// with the same machine, then records from -loadvm init.
func rrCommand(mode string, o CreateOptions) []string {
	machine := []string{
		"-nodefaults", "-display", "none", "-net", "none",
		"-machine", "q35,graphics=off,vmport=off,hpet=off",
		"-accel", "tcg,thread=single",
		// qemu64 has no RDRAND/RDSEED, whose results would not be logged.
		"-cpu", "qemu64",
		"-smp", "1", "-m", o.RAM,
		"-readconfig", runInGuest + "/kernel.cfg",
		"-drive", "file=/storage/data.qcow2,if=none,id=img-direct,format=qcow2",
		"-drive", "driver=blkreplay,if=none,image=img-direct,id=img-blkreplay",
		"-device", "virtio-scsi-pci,id=scsi0",
		"-device", "scsi-hd,drive=img-blkreplay,bus=scsi0.0",
		"-device", "pvpanic", "-action", "panic=pause",
		"-device", "vmcoreinfo",
		"-device", "virtio-serial-pci,id=vser0",
		// serial4: the fifth -serial, which q35 leaves off the ISA UARTs.
		"-device", "virtserialport,bus=vser0.0,chardev=serial4,name=org.qemu.guest_agent.0",
	}
	// The agent's chardev is a pair of FIFOs, open from start to end: a
	// socket's connections and disconnections open and close the port for
	// the guest, and QEMU does not log them, so the replay would diverge.
	agent := "pipe:" + runInGuest + "/" + rrAgentPipe
	if mode == "replay" {
		// The guest's input comes from the log; a socket with no client
		// would hold the port's output back, so it goes to a file.
		agent = "file:" + runInGuest + "/qga-replay.out"
	}
	run := append([]string{"qemu-system-x86_64"}, machine...)
	run = append(run,
		"-qmp", "unix:"+runInGuest+"/qmp.sock,server=on,wait=off",
		"-gdb", "unix:"+runInGuest+"/gdb.sock,server=on,wait=off",
		"-serial", "unix:"+runInGuest+"/serial.sock,server=on,wait=off",
		"-serial", "null", "-serial", "null", "-serial", "null",
		"-serial", agent)
	logOpt := "shift=auto,rr=" + mode + ",rrfile=" + runInGuest + "/" + rrLogFile
	if mode == "replay" {
		return append(run, "-icount", logOpt+",rrsnapshot="+rrSnapshot, "-S")
	}
	save := append([]string{"qemu-system-x86_64"}, machine...)
	save = append(save, "-icount", "shift=auto", "-S", "-monitor", "stdio")
	for range 5 {
		save = append(save, "-serial", "null")
	}
	run = append(run, "-icount", logOpt, "-loadvm", rrSnapshot)
	fifo := runInGuest + "/" + rrAgentPipe
	return []string{"/bin/sh", "-c", "set -e; rm -f " + fifo + ".in " + fifo + ".out; mkfifo " + fifo + ".in " + fifo + ".out; " +
		"printf 'savevm " + rrSnapshot + "\\nquit\\n' | " +
		shellJoin(save) + " >/dev/null; exec " + shellJoin(run)}
}

// shellJoin quotes args for /bin/sh.
func shellJoin(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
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
		st, err := m.cfg.Runtime.Inspect(ctx, src.ContainerID)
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
		Kernel: src.Kernel, kernelCmdline: src.KernelAppend, QemuBuild: src.QemuBuild, HotplugPorts: portsOf(src.Meta),
		replay: &replaySpec{of: src.ID, disk: filepath.Join(src.dir, "disk", "data.qcow2"), log: logPath},
	})
	if err != nil {
		return nil, err
	}
	res.Replay = vm.ID
	// Reverse execution seeks from the nearest snapshot that carries an
	// instruction count, and "init" was saved outside record/replay (see
	// rrCommand): save one at instruction 0 of the replay. (A new name:
	// QEMU 11.1 asserts when savevm replaces a snapshot under blkreplay.)
	if err := replaySavevm(ctx, vm); err != nil {
		_ = m.Destroy(context.WithoutCancel(ctx), vm.ID)
		return nil, err
	}
	res.Note = "paused before the first replayed instruction: dbg_attach, set breakpoints, then dbg_continue; " +
		"dbg_command 'reverse-continue' / 'reverse-stepi' runs backwards (to a breakpoint or watchpoint); " +
		"QEMU does that by replaying again from the start, so each reverse command takes about as long as the replay so far " +
		"(twice that for reverse-continue): use a large wait_s (up to 3600) and, if still running, events_wait(types=[\"debug\"]). " +
		"Guest input (guest_exec, serial_send) is ignored: the guest replays the recorded run. The replay ends where the recording ended."
	return res, nil
}

func replaySavevm(ctx context.Context, vm *VM) error {
	q, err := vm.QMP()
	if err != nil {
		return err
	}
	var hmp string
	if err := q.Execute(ctx, "human-monitor-command", map[string]any{"command-line": "savevm " + rrSeekSnapshot}, &hmp); err != nil {
		return fmt.Errorf("savevm: %w", err)
	}
	if hmp = strings.TrimSpace(hmp); hmp != "" {
		return fmt.Errorf("savevm: %s", hmp)
	}
	return nil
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

// Pacing of console input to a recording guest (see serial.SetPace): its
// UART gets the recorded input in bursts and has a 16-byte FIFO.
var (
	rrConsolePace  = 4
	rrConsoleDelay = 150 * time.Millisecond
)
