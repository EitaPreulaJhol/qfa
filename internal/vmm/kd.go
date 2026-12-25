package vmm

// Windows kernel debugging over kdcom.
//
// The target VM's COM2 (run/kd.sock) is its kernel debug port. A second
// Windows VM (the "debugger VM", any VM of an image with the Debugging Tools)
// runs kd.exe on its COM3 (run/kdhost.sock). qfa-server bridges the two
// sockets, so the VMs never see each other. kd.exe's console is relayed by
// qfa-winhelper.exe over a virtio-serial port (run/ctl.sock).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/events"
	"qfa/internal/qga"
	"qfa/internal/serial"
	"qfa/internal/syndbg"
	"qfa/internal/unixsock"
	"qfa/internal/winfiles"
	"qfa/internal/winhelper"
)

const (
	kdExe = `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe`
	// @SYMSRV@ is qfa-winhelper's local proxy to qfa-server's persistent
	// symbol cache (or Microsoft's server directly on VMs without the file
	// port); C:\qfa\sym is the debugger VM's own downstream cache.
	kdSymDefault = `srv*C:\qfa\sym*@SYMSRV@`
	kdDumpDir    = `C:\qfa\dumps`

	// kdcom polls the debug port for this byte to break in.
	kdBreakinByte = 'b'

	// KDNET over the bridged e1000e link: link-local addresses, no DHCP.
	kdnetHostIP = "169.254.10.1"
	kdnetPort   = 50000
	kdnetKey    = "1.2.3.4" // the link is private to the two VMs
)

var (
	kdPromptRe   = regexp.MustCompile(`(?:^|\n)(?:\d+: )?kd> $`)
	kdOpenedRe   = regexp.MustCompile(`Waiting to reconnect|Kernel Debugger connection established`)
	kdLinkedRe   = regexp.MustCompile(`Kernel Debugger connection established|Connected to target \S+ on port`)
	kdnetBusRe   = regexp.MustCompile(`busparams=(\d+\.\d+\.\d+), Intel\(R\) 82574L`)
	kdnetLocRe   = regexp.MustCompile(`PCI bus (\d+), device (\d+), function (\d+)`)
	kdBugcheckRe = regexp.MustCompile(`Fatal System Error: (0x[0-9A-Fa-f]+)`)
	kdExitRe     = regexp.MustCompile(`\[qfa-winhelper\] debugger exited`)
)

// KD is a kernel debugging session attached to a target VM.
type KD struct {
	DebuggerVM string    `json:"debugger_vm"`
	Transport  string    `json:"transport"` // com | net | syndbg | dump
	AttachedAt time.Time `json:"attached_at"`
	DumpFile   string    `json:"dump_file,omitempty"` // host path (dump sessions)
	// Hypervisor: this session debugs the Windows hypervisor (hvix64) over
	// the target's COM3 instead of its kernel over COM2.
	Hypervisor bool `json:"hypervisor,omitempty"`

	target, host net.Conn
	twmu         sync.Mutex // writes to target
	con          *serial.Console
	cmdmu        sync.Mutex // one command at a time
	cursor       int64      // console output consumed so far
	broken       atomic.Bool
	toTarget     atomic.Int64
	toHost       atomic.Int64
	closeOnce    sync.Once
	bridge       *syndbg.Bridge // syndbg transport only
	cleanup      func()         // e.g. remove the relay sidecar
	stateChange  atomic.Bool    // hypervisor over com: the target sent a kdcom state change
	files        net.Conn       // debugger VM's file port (symbols, dumps)
}

func (k *KD) close() {
	k.closeOnce.Do(func() {
		for _, c := range []io.Closer{k.target, k.host, k.files} {
			if c != nil {
				c.Close()
			}
		}
		if k.con != nil {
			k.con.Close()
		}
		if k.cleanup != nil {
			go k.cleanup()
		}
	})
}

// netLike reports whether kd talks KDNET (break-in by Ctrl+C, the target
// connects by itself).
func (k *KD) netLike() bool { return k.Transport == "net" || k.Transport == "syndbg" }

func (k *KD) linkBytes() (toTarget, toHost int64) {
	if k.bridge != nil {
		return k.bridge.ToTarget.Load(), k.bridge.ToHost.Load()
	}
	return k.toTarget.Load(), k.toHost.Load()
}

// writeTarget sends bytes to the target's debug port.
func (k *KD) writeTarget(p []byte) error {
	k.twmu.Lock()
	defer k.twmu.Unlock()
	_, err := k.target.Write(p)
	return err
}

type kdTargetWriter struct{ k *KD }

func (w kdTargetWriter) Write(p []byte) (int, error) {
	if err := w.k.writeTarget(p); err != nil {
		return 0, err
	}
	w.k.toTarget.Add(int64(len(p)))
	return len(p), nil
}

// kdBreakinBanner is part of what kd prints when the target stops for a
// break-in (not for a breakpoint or an exception).
const kdBreakinBanner = "You are seeing this message because you pressed"

// kdcomFramer forwards whole kdcom packets. The hypervisor's debugger polls
// its UART and drops a packet whose bytes arrive spaced out, as they do
// from the debugger VM's emulated UART: it then answers every GetVersion
// with a reset and kd never connects. Bytes outside packets (the 'b'
// break-in) go through at once.
type kdcomFramer struct {
	w    io.Writer
	pend []byte
}

const kdcomMaxData = 4096

func (f *kdcomFramer) Write(p []byte) (int, error) {
	f.pend = append(f.pend, p...)
	for len(f.pend) > 0 {
		n := kdcomFrameLen(f.pend)
		if n == 0 {
			break // a packet still arriving
		}
		if _, err := f.w.Write(f.pend[:n]); err != nil {
			return 0, err
		}
		f.pend = f.pend[n:]
	}
	return len(p), nil
}

// kdcomFrameLen returns how many leading bytes of b form a unit to forward:
// a whole packet, or 1 for a byte that does not start one; 0 if b starts
// with a packet that is still incomplete.
func kdcomFrameLen(b []byte) int {
	for i, c := range b {
		if i == 4 {
			break
		}
		if c != b[0] || (c != '0' && c != 'i') {
			return 1
		}
	}
	if len(b) < 16 {
		return 0
	}
	if b[0] == 'i' { // control packet: no data, no trailer
		return 16
	}
	cnt := int(b[6]) | int(b[7])<<8
	if cnt > kdcomMaxData {
		return 1
	}
	if len(b) < 16+cnt+1 {
		return 0
	}
	return 16 + cnt + 1
}

// stateChangeTap notes when the target stops: a kdcom state-change packet
// (leader "0000", type 7) whose NewState is an exception (0x3030). hvix64
// also sends load-symbols state changes (0x3031) while it starts, which kd
// acknowledges and lets run.
type stateChangeTap struct {
	w    io.Writer
	seen *atomic.Bool
	tail []byte
}

var kdcomStateChange = []byte{'0', '0', '0', '0', 7, 0}

// kdcomExceptionStop reports whether b holds an exception state change; it
// needs the header (16 bytes) and NewState (4) after the leader.
func kdcomExceptionStop(b []byte) bool {
	for off := 0; ; {
		i := bytes.Index(b[off:], kdcomStateChange)
		if i < 0 {
			return false
		}
		i += off
		if len(b) >= i+20 && b[i+16] == 0x30 && b[i+17] == 0x30 && b[i+18] == 0 && b[i+19] == 0 {
			return true
		}
		off = i + 1
	}
}

func (t *stateChangeTap) Write(p []byte) (int, error) {
	if !t.seen.Load() {
		b := append(t.tail, p...)
		if kdcomExceptionStop(b) {
			t.seen.Store(true)
		}
		if n := 19; len(b) > n { // a packet start cut at the end
			b = b[len(b)-n:]
		}
		t.tail = append(t.tail[:0], b...)
	}
	return t.w.Write(p)
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// KDResult is the outcome of a kd interaction.
type KDResult struct {
	Output  string `json:"output"`
	State   string `json:"state"` // broken (prompt shown) | running
	Message string `json:"message,omitempty"`
}

// HypervisorSuffix appended to a VM id names the VM's hypervisor kd session
// (kd tools with target=hypervisor) instead of its kernel's.
const HypervisorSuffix = "/hv"

// splitKDID returns the VM id and whether the hypervisor session is meant.
func splitKDID(id string) (string, bool) {
	if base, ok := strings.CutSuffix(id, HypervisorSuffix); ok {
		return base, true
	}
	return id, false
}

// kdOf returns the VM and the kd session an id (possibly with
// HypervisorSuffix) names.
func (m *Manager) kdOf(id string) (*VM, *KD, bool, error) {
	base, hv := splitKDID(id)
	vm, err := m.Get(base)
	if err != nil {
		return nil, nil, hv, err
	}
	return vm, vm.kdSessionOf(hv), hv, nil
}

func (vm *VM) kdSession() *KD { return vm.kdSessionOf(false) }

func (vm *VM) kdSessionOf(hv bool) *KD {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if hv {
		return vm.hvkd
	}
	return vm.kd
}

// killKD ends both kd sessions (the VM is going away).
func (vm *VM) killKD() {
	vm.killKDOf(false)
	vm.killKDOf(true)
}

func (vm *VM) killKDOf(hv bool) {
	vm.mu.Lock()
	k := vm.kd
	if hv {
		k, vm.hvkd = vm.hvkd, nil
	} else {
		vm.kd = nil
	}
	vm.mu.Unlock()
	if k != nil {
		k.close()
	}
}

// KDAttachOptions configures KDAttach.
type KDAttachOptions struct {
	DebuggerVM string
	Transport  string // com (default), net or syndbg; must match the target's kd_configure
	SymbolPath string // default: Microsoft symbol server, cached in C:\qfa\sym
	// SymbolFiles are host paths of PDBs to copy to C:\qfa\drv in the
	// debugger VM, which is then prepended to the symbol path.
	SymbolFiles []string
	BreakIn     bool // break into the target as soon as kd connects
	Wait        time.Duration
}

// KDAttach starts kd.exe in the debugger VM and connects it to the target's
// debug port. The target must have been booted with kernel debugging on COM2
// (the windows-11-dbg image does this).
func (m *Manager) KDAttach(ctx context.Context, targetID string, o KDAttachOptions) (*KDResult, error) {
	tvm, dvm, err := m.kdVMs(targetID, o.DebuggerVM)
	if err != nil {
		return nil, err
	}
	if o.Wait <= 0 {
		o.Wait = 60 * time.Second
	}
	if o.Transport == "" {
		o.Transport = "com"
	}
	switch o.Transport {
	case "com", "net":
	case "syndbg":
		if !tvm.HvSyndbg {
			return nil, errors.New("syndbg needs a target created with hv_syndbg=true")
		}
	default:
		return nil, errors.New(`transport must be "com", "net" or "syndbg"`)
	}
	symPath, err := m.kdPrepare(ctx, dvm, o.SymbolPath, o.SymbolFiles)
	if err != nil {
		return nil, err
	}

	kdArgs := []string{"-k", "com:port=com3,baud=115200"}
	tsock, hsock := "kd.sock", "kdhost.sock"
	_, hv := splitKDID(targetID)
	k := &KD{DebuggerVM: dvm.ID, Transport: o.Transport, AttachedAt: time.Now().UTC(), Hypervisor: hv}
	if hv {
		switch o.Transport {
		case "com":
			// The target's COM3 (kdhost.sock) carries hvix64's debugger
			// (bcdedit /hypervisorsettings serial debugport:3).
			tsock = "kdhost.sock"
		case "net":
			// hvix64's KDNET on the target's e1000e (kdnet.sock), which
			// the kernel's debugger must then not use.
			if kk := tvm.kdSession(); kk != nil && kk.Transport == "net" {
				return nil, errors.New("the kernel's kd uses the target's KDNET NIC; attach the hypervisor over com, or the kernel over com")
			}
		default:
			return nil, errors.New("the hypervisor debug link is com or net")
		}
	} else if o.Transport == "net" {
		if hk := tvm.kdSessionOf(true); hk != nil && hk.Transport == "net" {
			return nil, errors.New("the hypervisor's kd uses the target's KDNET NIC")
		}
	}
	if o.Transport != "com" {
		if err := kdnetPrepareDebugger(ctx, dvm); err != nil {
			return nil, err
		}
		kdArgs = []string{"-k", fmt.Sprintf("net:port=%d,key=%s", kdnetPort, kdnetKey)}
		tsock, hsock = "kdnet.sock", "kdnet.sock"
	}
	if o.Transport == "syndbg" {
		cleanup, err := m.startSyndbgRelay(ctx, tvm)
		if err != nil {
			return nil, err
		}
		k.cleanup = cleanup
		tsock = "syndbg.sock"
		k.bridge = &syndbg.Bridge{TargetIP: net.ParseIP(syndbgTargetIP), TargetMAC: syndbgTargetMAC,
			HostIP: net.ParseIP(kdnetHostIP), Port: kdnetPort}
	}
	// The relay's socket appears a moment after its container starts.
	for i := 0; ; i++ {
		if k.target, err = unixsock.Dial(ctx, filepath.Join(tvm.RunDir(), tsock)); err == nil || i == 50 || o.Transport != "syndbg" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		k.close()
		return nil, fmt.Errorf("target debug port: %w", err)
	}
	if k.host, err = unixsock.Dial(ctx, filepath.Join(dvm.RunDir(), hsock)); err != nil {
		k.close()
		return nil, fmt.Errorf("debugger VM %s: %w", hsock, err)
	}
	// Bridge the link: serial bytes, or length-prefixed ethernet frames of
	// QEMU's stream netdev (plain byte streams to copy), or, for syndbg,
	// relayed datagrams translated to ethernet frames.
	if k.bridge != nil {
		go func() {
			_ = k.bridge.Run(k.target, k.host)
			k.close()
		}()
	} else {
		k.bridgeCopy()
	}
	if err := m.kdStart(ctx, tvm, dvm, k, append(kdArgs, "-y", symPath), nil); err != nil {
		return nil, err
	}

	wctx, cancel := context.WithTimeout(ctx, o.Wait)
	defer cancel()
	if k.Hypervisor {
		// Always from boot: a running hypervisor often ignores a new
		// debugger, and over serial resuming from a break-in sends the
		// 1.3 KB SetContext packet it may fail to receive; from a break
		// while it starts, 'g' works.
		if !k.netLike() {
			if ready := m.kdWait(wctx, k, kdOpenedRe); !kdOpenedRe.MatchString(ready.Output) {
				ready.Message = "kd did not open its port; see output"
				return ready, nil
			}
		}
		// A hypervisor left stopped (an earlier session) connects at once:
		// take that stop instead of rebooting under a kd sitting at its
		// prompt, which would not answer the new boot's state changes.
		pctx, pcancel := context.WithTimeout(ctx, 15*time.Second)
		k.cmdmu.Lock()
		res := m.kdWait(pctx, k, kdPromptRe)
		k.cmdmu.Unlock()
		pcancel()
		if res.State != "broken" {
			res = m.kdHypervisorBoot(ctx, tvm, k)
		}
		if res.State != "broken" {
			res.Message = "the hypervisor did not stop at boot for kd; was it configured with kd_configure hypervisor=on (and the same transport)?"
			return res, nil
		}
		if !o.BreakIn {
			return m.KDCommand(ctx, targetID, "g", 2*time.Second)
		}
		return res, nil
	}
	if k.netLike() {
		// A KDNET target connects to kd by itself.
		res := m.kdWait(wctx, k, kdLinkedRe)
		if !kdLinkedRe.MatchString(res.Output) {
			res.Message = "kd is waiting but the target has not connected; was it configured with kd_configure transport=net (and rebooted)?"
			return res, nil
		}
		if o.BreakIn {
			k.cmdmu.Lock()
			br := m.kdBreakLocked(wctx, k)
			k.cmdmu.Unlock()
			br.Output = res.Output + br.Output
			return br, nil
		}
		return res, nil
	}
	// A running kdcom target only talks after a break-in (kd's own "-b"
	// sends resync packets, which kdcom ignores while the target runs).
	// Break in once to establish the session, then resume unless asked not to.
	ready := m.kdWait(wctx, k, kdOpenedRe)
	if !kdOpenedRe.MatchString(ready.Output) {
		ready.Message = "kd did not open its port; see output"
		return ready, nil
	}
	k.cmdmu.Lock()
	res := m.kdBreakLocked(wctx, k)
	k.cmdmu.Unlock()
	res.Output = ready.Output + res.Output
	if res.State != "broken" {
		res.Message = "kd is running but the target did not answer a break-in; is it booted with debugging on COM2?"
		return res, nil
	}
	if !o.BreakIn {
		return m.KDCommand(ctx, targetID, "g", 2*time.Second)
	}
	return res, nil
}

// kdVMs checks a target/debugger VM pair for a new kd session.
func (m *Manager) kdVMs(targetID, debuggerID string) (tvm, dvm *VM, err error) {
	targetID, hv := splitKDID(targetID)
	if tvm, err = m.Get(targetID); err != nil {
		return nil, nil, err
	}
	if dvm, err = m.Get(debuggerID); err != nil {
		return nil, nil, fmt.Errorf("debugger VM: %w", err)
	}
	if tvm == dvm {
		return nil, nil, errors.New("the debugger VM must be a different VM than the target")
	}
	for _, v := range []*VM{tvm, dvm} {
		if v.OS != "windows" {
			return nil, nil, fmt.Errorf("VM %s is not a Windows VM", v.ID)
		}
	}
	if dvm.Stealth {
		return nil, nil, fmt.Errorf("VM %s is a stealth VM: it has no channel for kd's console (virtio-serial) and cannot be a debugger VM; use a windows-11-dbg VM", dvm.ID)
	}
	if tvm.kdSessionOf(hv) != nil {
		return nil, nil, fmt.Errorf("kd is already attached to this VM's %s; use kd_detach first", strings.TrimSpace(kdWhat(hv)))
	}
	for _, v := range m.List() {
		for _, h := range []bool{false, true} {
			k := v.kdSessionOf(h)
			if k != nil && k.DebuggerVM == dvm.ID {
				return nil, nil, fmt.Errorf("VM %s is already the debugger of VM %s", dvm.ID, v.ID)
			}
			if hv && k != nil && k.DebuggerVM == tvm.ID && k.Transport == "com" {
				return nil, nil, fmt.Errorf("VM %s debugs VM %s over its COM3, which a hypervisor session needs", tvm.ID, v.ID)
			}
		}
	}
	return tvm, dvm, nil
}

// kdPrepare readies the debugger VM: stops a leftover kd, installs
// qfa-winhelper.exe and copies driver PDBs. It returns the symbol path.
func (m *Manager) kdPrepare(ctx context.Context, dvm *VM, symPath string, pdbs []string) (string, error) {
	if symPath == "" {
		symPath = kdSymDefault
	}
	g := dvm.QGA()
	if err := g.Ping(ctx); err != nil {
		return "", fmt.Errorf("debugger VM guest agent: %w (is it booted?)", err)
	}
	// A kd left over from an earlier session (e.g. before a qfa-server
	// restart) would hold COM3 and the helper binary.
	_, _ = g.Exec(ctx, `C:\Windows\System32\taskkill.exe`, []string{"/f", "/im", "kd.exe", "/im", "qfa-winhelper.exe"}, nil, 4096)
	helper, err := pushWinHelper(ctx, g)
	if err != nil {
		return "", err
	}
	dvm.mu.Lock()
	dvm.kdHelper = helper
	dvm.mu.Unlock()
	if len(pdbs) > 0 {
		_, _ = g.Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c", `if not exist C:\qfa\drv mkdir C:\qfa\drv`}, nil, 4096)
		for _, f := range pdbs {
			data, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			if err := g.WriteFile(ctx, `C:\qfa\drv\`+filepath.Base(f), data); err != nil {
				return "", fmt.Errorf("copy %s to the debugger VM: %w", filepath.Base(f), err)
			}
		}
		symPath = `C:\qfa\drv;` + symPath
	}
	return symPath, nil
}

// kdStart connects to the debugger VM's console and file ports and starts
// kd.exe (kdArgs) under qfa-winhelper, which first fetches the given files
// (HOSTPATH=LOCALPATH). The link, if any, is already bridged. On success the
// session is the target's; on failure k is closed.
func (m *Manager) kdStart(ctx context.Context, tvm, dvm *VM, k *KD, kdArgs, fetch []string) error {
	onLine := func(line string, _ int64) {
		if k.Transport != "dump" && strings.Contains(line, "SecureKernel virtual image base") {
			tvm.noteSecureKernel(line)
		}
		if mm := kdBugcheckRe.FindStringSubmatch(line); mm != nil && k.Transport != "dump" {
			tvm.Events.Publish(events.Event{Class: events.ClassCrash, Type: "bugcheck", Source: "kd",
				Detail: strings.TrimSpace(serial.Clean(line)), Data: map[string]any{"code": mm[1]}})
		}
	}
	var err error
	if k.con, err = serial.Dial(ctx, filepath.Join(dvm.RunDir(), "ctl.sock"), 4<<20, onLine); err != nil {
		k.close()
		return fmt.Errorf("debugger VM console port: %w", err)
	}
	k.cursor = k.con.End()

	args := []string{"-port", "org.qfa.kd.0"}
	if fc, err := unixsock.Dial(ctx, filepath.Join(dvm.RunDir(), "files.sock")); err == nil {
		k.files = fc
		go func() { _ = winfiles.Serve(fc, m.filesHandler(k)) }()
		args = append(args, "-files", "org.qfa.files.0")
		for _, f := range fetch {
			args = append(args, "-fetch", f)
		}
	} else if len(fetch) > 0 {
		k.close()
		return fmt.Errorf("debugger VM %s has no file port (created by an older qfa); create a new debugger VM", dvm.ID)
	}
	args = append(append(args, "--", kdExe), kdArgs...)
	dvm.mu.Lock()
	helper := dvm.kdHelper
	dvm.mu.Unlock()
	if helper == "" {
		helper = winHelperPath()
	}
	_, err = dvm.QGA().Launch(ctx, helper, args)
	// The agent can be starved for a minute at a time while the host writes
	// and copies a fresh multi-GB dump, more than once in a row. Retry while
	// it comes back: if an earlier call did start the helper, a later one
	// cannot open the kd port and exits.
	for try, until := 0, time.Now().Add(6*time.Minute); err != nil && try < 4 && time.Now().Before(until); try++ {
		var qerr *qga.Error
		if errors.As(err, &qerr) || waitAgent(ctx, dvm, time.Until(until)) != nil {
			break // the agent refused the command, or never came back
		}
		_, err = dvm.QGA().Launch(ctx, helper, args)
	}
	if err != nil {
		k.close()
		return fmt.Errorf("start kd: %w", err)
	}
	tvm.mu.Lock()
	if k.Hypervisor {
		tvm.hvkd = k
	} else {
		tvm.kd = k
	}
	tvm.mu.Unlock()
	detail := "kd running in VM " + dvm.ID
	if k.Transport == "dump" {
		detail = "kd opened a dump of this VM in VM " + dvm.ID
	}
	tvm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_attached", Source: "qfa", Detail: kdWhat(k.Hypervisor) + detail})
	return nil
}

// filesHandler answers the debugger VM's file requests for session k.
func (m *Manager) filesHandler(k *KD) winfiles.Handler {
	return func(p string) (int, int64, io.ReadCloser) {
		if rest, ok := strings.CutPrefix(p, "sym/"); ok && m.cfg.SymCache != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			return m.cfg.SymCache.Get(ctx, rest)
		}
		if rest, ok := strings.CutPrefix(p, "dump/"); ok && k.DumpFile != "" && rest == filepath.Base(k.DumpFile) {
			f, err := os.Open(k.DumpFile)
			if err != nil {
				return 404, 0, nil
			}
			st, err := f.Stat()
			if err != nil {
				f.Close()
				return 404, 0, nil
			}
			return 200, st.Size(), f
		}
		return 404, 0, nil
	}
}

// kdWait reads kd's console until re matches or ctx ends.
func (m *Manager) kdWait(ctx context.Context, k *KD, re *regexp.Regexp) *KDResult {
	text, next, err := k.con.WaitFor(ctx, k.cursor, re)
	k.cursor = next
	if err != nil {
		// Timed out (or link closed): text is everything that arrived.
		k.cursor = k.con.End()
	}
	if kdPromptRe.MatchString(text) {
		k.broken.Store(true)
	}
	res := &KDResult{Output: strings.TrimRight(text, " "), State: "running"}
	if k.broken.Load() {
		res.State = "broken"
	}
	if kdExitRe.MatchString(text) {
		res.Message = "kd exited; use kd_detach and kd_attach again"
	}
	return res
}

// KDCommand runs a kd command and waits for the next prompt. An empty command
// just reads output (e.g. after "g", to wait for a breakpoint).
func (m *Manager) KDCommand(ctx context.Context, id, cmd string, wait time.Duration) (*KDResult, error) {
	vm, k, _, err := m.kdOf(id)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, errors.New("kd is not attached to this VM; use kd_attach")
	}
	if strings.ContainsAny(cmd, "\r\n") {
		return nil, errors.New("one command per call (use ';' to chain kd commands)")
	}
	k.cmdmu.Lock()
	defer k.cmdmu.Unlock()
	if wait <= 0 {
		wait = 30 * time.Second
	}
	cmd = strings.TrimSpace(cmd)
	if cmd != "" {
		if !k.broken.Load() {
			return nil, errors.New("target is running; use kd_break first (or an empty command to wait for it to stop)")
		}
		// Discard anything that arrived since the last call.
		k.cursor = k.con.End()
		if err := k.con.Write([]byte(cmd + "\r\n")); err != nil {
			return nil, err
		}
		if isResume(cmd) && k.Transport != "dump" {
			k.broken.Store(false)
		}
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	res := m.kdWait(wctx, k, kdPromptRe)
	// hvix64 over com: break-in bytes sent while it booted wait in the
	// UART's buffer, and each stops it again right after a resume. Such a
	// stop shows kd's break-in banner (a breakpoint does not): resume again.
	for i := 0; k.Hypervisor && isResume(cmd) && res.State == "broken" && strings.Contains(res.Output, kdBreakinBanner) && i < 10; i++ {
		k.cursor = k.con.End()
		if err := k.con.Write([]byte(cmd + "\r\n")); err != nil {
			return nil, err
		}
		k.broken.Store(false)
		res = m.kdWait(wctx, k, kdPromptRe)
	}
	if res.State == "running" && cmd != "" && (!isResume(cmd) || k.Transport == "dump") {
		res.Message = "no prompt yet; the command may still be running (call again with an empty command)"
	}
	if res.State == "broken" {
		vm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_prompt", Source: "kd", Detail: lastLine(res.Output)})
	}
	return res, nil
}

func isResume(cmd string) bool {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return false
	}
	switch strings.ToLower(f[0]) {
	case "g", "gh", "gn", "gu":
		return true
	}
	return false
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\n ")
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// KDBreak breaks into a running target by sending the kdcom break-in byte.
func (m *Manager) KDBreak(ctx context.Context, id string, wait time.Duration) (*KDResult, error) {
	_, k, _, err := m.kdOf(id)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, errors.New("kd is not attached to this VM; use kd_attach")
	}
	if k.Transport == "dump" {
		return nil, errors.New("this kd session is a crash dump; there is nothing to break into")
	}
	k.cmdmu.Lock()
	defer k.cmdmu.Unlock()
	if k.broken.Load() {
		return &KDResult{State: "broken", Message: "target already broken in"}, nil
	}
	if wait <= 0 {
		wait = 15 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return m.kdBreakLocked(wctx, k), nil
}

// kdBreakLocked sends the break-in byte and waits for kd's prompt. The byte
// is resent only while the target stays silent: extra bytes would sit in
// kdcom's buffer and break the target again right after the next "g".
// Callers hold k.cmdmu.
func (m *Manager) kdBreakLocked(ctx context.Context, k *KD) *KDResult {
	k.cursor = k.con.End()
	done := make(chan struct{})
	if k.netLike() {
		// Over KDNET kd itself sends the break request, on Ctrl+C, which
		// qfa-winhelper raises when it reads 0x03.
		go func() {
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			for {
				_ = k.con.Write([]byte{0x03})
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
		res := m.kdWait(ctx, k, kdPromptRe)
		close(done)
		if res.State != "broken" {
			res.Message = "target did not break in; is kd connected?"
		}
		return res
	}
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			before := k.toHost.Load()
			_ = k.writeTarget([]byte{kdBreakinByte})
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if k.toHost.Load() != before {
				return // the target answered; kd takes it from here
			}
		}
	}()
	res := m.kdWait(ctx, k, kdPromptRe)
	close(done)
	if res.State != "broken" {
		res.Message = "target did not break in; is kd connected?"
	}
	return res
}

// KDDetach resumes the target if it is broken in, stops kd in the debugger
// VM and drops the link. The target keeps running with debugging enabled and
// no debugger (a later breakpoint or bugcheck waits for one).
func (m *Manager) KDDetach(ctx context.Context, id string) (string, error) {
	vm, k, hv, err := m.kdOf(id)
	if err != nil {
		return "", err
	}
	if k == nil {
		return "kd was not attached", nil
	}
	k.cmdmu.Lock()
	msg := "detached; target running"
	if k.Transport == "dump" {
		_ = k.con.Write([]byte("q\r\n"))
		msg = "dump closed"
	} else if k.broken.Load() {
		_ = k.con.Write([]byte("g\r\n"))
		time.Sleep(time.Second) // let the resume packet reach the target
		k.broken.Store(false)
		msg = "target resumed; detached"
	}
	k.cmdmu.Unlock()
	if dvm, err := m.Get(k.DebuggerVM); err == nil {
		_, _ = dvm.QGA().Exec(ctx, `C:\Windows\System32\taskkill.exe`, []string{"/f", "/im", "kd.exe"}, nil, 4096)
		if k.Transport == "dump" && k.cleanup == nil {
			// A copied dump: free the debugger VM's disk (the dump is as
			// large as the target's RAM); kd may take a moment to let go.
			go func() {
				for i := 0; i < 5; i++ {
					time.Sleep(time.Second)
					res, err := dvm.QGA().Exec(context.Background(), `C:\Windows\System32\cmd.exe`,
						[]string{"/c", "rmdir /s /q " + kdDumpDir}, nil, 4096)
					if err == nil && res.ExitCode != nil && *res.ExitCode == 0 {
						return
					}
				}
			}()
		}
	}
	vm.killKDOf(hv)
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_detached", Source: "qfa", Detail: kdWhat(hv)})
	return msg, nil
}

// KDStatus describes the kd session of a VM, if any.
type KDStatus struct {
	Attached   bool      `json:"attached"`
	DebuggerVM string    `json:"debugger_vm,omitempty"`
	Transport  string    `json:"transport,omitempty"`
	DumpFile   string    `json:"dump_file,omitempty"`
	State      string    `json:"state,omitempty"`
	AttachedAt time.Time `json:"attached_at,omitzero"`
	ToTarget   int64     `json:"bytes_to_target"`
	ToDebugger int64     `json:"bytes_to_debugger"`
}

func (vm *VM) KDStatus() KDStatus { return vm.KDStatusOf(false) }

// KDStatusOf describes the kernel (hv=false) or hypervisor kd session.
func (vm *VM) KDStatusOf(hv bool) KDStatus {
	k := vm.kdSessionOf(hv)
	if k == nil {
		return KDStatus{}
	}
	st := KDStatus{Attached: true, DebuggerVM: k.DebuggerVM, Transport: k.Transport, DumpFile: k.DumpFile, State: "running", AttachedAt: k.AttachedAt}
	st.ToTarget, st.ToDebugger = k.linkBytes()
	broken := k.broken.Load()
	if !broken && k.cmdmu.TryLock() { // it may have stopped since the last command
		broken = atPrompt(k.con, k.cursor, kdPromptRe)
		k.cmdmu.Unlock()
	}
	if broken {
		st.State = "broken"
	}
	return st
}

// KDDrop ends a kd session without touching the target (used before a
// snapshot restore, which replaces the target's side of the kdcom session).
// It reports whether a session existed.
func (m *Manager) KDDrop(ctx context.Context, id string) bool {
	vm, k, hv, err := m.kdOf(id)
	if err != nil {
		return false
	}
	if k == nil || k.Transport == "dump" {
		return false // a dump does not depend on the VM's current state
	}
	if dvm, err := m.Get(k.DebuggerVM); err == nil {
		_, _ = dvm.QGA().Exec(ctx, `C:\Windows\System32\taskkill.exe`, []string{"/f", "/im", "kd.exe"}, nil, 4096)
	}
	vm.killKDOf(hv)
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_detached", Source: "qfa", Detail: kdWhat(hv) + "dropped for snapshot restore"})
	return true
}

// kdnetPrepareDebugger gives the debugger VM's bridged e1000e the KDNET host
// address and lets kd's UDP port through the firewall.
func kdnetPrepareDebugger(ctx context.Context, dvm *VM) error {
	mac := strings.ToUpper(strings.ReplaceAll(kdnetMACFor(dvm.macID(), dvm.Stealth), ":", "-"))
	script := fmt.Sprintf(`$ErrorActionPreference='Stop'
$a = Get-NetAdapter | Where-Object { $_.MacAddress -eq '%s' }
if (-not $a) { throw 'KDNET NIC %s not found' }
Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Disabled
Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress %s -PrefixLength 16 | Out-Null
if (-not (Get-NetFirewallRule -DisplayName qfa-kdnet -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName qfa-kdnet -Direction Inbound -Protocol UDP -LocalPort %d -Action Allow | Out-Null
}
'ok'`, mac, mac, kdnetHostIP, kdnetPort)
	res, err := dvm.QGA().Exec(ctx, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		[]string{"-NoProfile", "-NonInteractive", "-Command", script}, nil, 8192)
	if err != nil {
		return fmt.Errorf("configure KDNET NIC in debugger VM: %w", err)
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		return fmt.Errorf("configure KDNET NIC in debugger VM: %s%s", res.Stdout, res.Stderr)
	}
	return nil
}

// KDConfigure switches the target's kernel debug transport (bcdedit) and
// reboots it so the change takes effect.
func (m *Manager) KDConfigure(ctx context.Context, id, transport string) (string, error) {
	vm, err := m.Get(id)
	if err != nil {
		return "", err
	}
	if vm.OS != "windows" {
		return "", errors.New("not a Windows VM")
	}
	if vm.kdSession() != nil {
		return "", errors.New("kd is attached; kd_detach first")
	}
	if vm.SecureBoot {
		return "", errors.New("Secure Boot is on in this VM, and Windows does not let kernel debugging be turned on under it (bcdedit: protected by Secure Boot policy): create the VM with secure_boot=false")
	}
	if transport == "" {
		transport = "com"
	}
	g := vm.QGA()
	run := func(path string, args ...string) (string, error) {
		res, err := g.Exec(ctx, path, args, nil, 16384)
		if err != nil {
			return "", err
		}
		out := res.Stdout + res.Stderr
		if res.ExitCode == nil || *res.ExitCode != 0 {
			return out, fmt.Errorf("%s %s failed: %s", path, strings.Join(args, " "), out)
		}
		return out, nil
	}
	const bcd = `C:\Windows\System32\bcdedit.exe`
	var log strings.Builder
	switch transport {
	case "com":
		if _, err := run(bcd, "/dbgsettings", "serial", "debugport:2", "baudrate:115200"); err != nil {
			return "", err
		}
		log.WriteString("kdcom on COM2 at 115200")
	case "net":
		if !vm.NoHyperV {
			return "", errors.New("KDNET needs a VM created with no_hyperv=true: with Hyper-V enlightenments Windows routes KDNET to the hypervisor's synthetic debugger, which QEMU does not provide (the e1000e stays with the normal driver and kd never connects)")
		}
		var mm []string
		if out, err := run(`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kdnet.exe`); err == nil {
			if mm = kdnetBusRe.FindStringSubmatch(out); mm == nil {
				return "", fmt.Errorf("kdnet.exe does not list the e1000e NIC:\n%s", out)
			}
		} else {
			// No Debugging Tools (a stealth image): the KDNET NIC's PCI
			// location, found by its MAC.
			mac := strings.ToUpper(strings.ReplaceAll(kdnetMACFor(vm.macID(), vm.Stealth), ":", "-"))
			out, err := run(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command",
				`$a = Get-NetAdapter | Where-Object MacAddress -eq '`+mac+`'; if ($a) { (Get-PnpDeviceProperty -InstanceId $a.PnpDeviceID -KeyName DEVPKEY_Device_LocationInfo).Data }`)
			if err != nil {
				return "", err
			}
			l := kdnetLocRe.FindStringSubmatch(out)
			if l == nil {
				return "", fmt.Errorf("the KDNET NIC (%s) has no PCI location: %q", mac, out)
			}
			mm = []string{"", l[1] + "." + l[2] + "." + l[3]}
		}
		if _, err := run(bcd, "/dbgsettings", "net", "hostip:"+kdnetHostIP, fmt.Sprintf("port:%d", kdnetPort), "key:"+kdnetKey); err != nil {
			return "", err
		}
		// Pin the e1000e: under Hyper-V enlightenments KDNET would otherwise
		// pick the hypervisor's synthetic debugger (busparams=VM), which QEMU
		// does not provide.
		if _, err := run(bcd, "/set", "{dbgsettings}", "busparams", mm[1]); err != nil {
			return "", err
		}
		if _, err := run(bcd, "/set", "{dbgsettings}", "dhcp", "no"); err != nil {
			return "", err
		}
		fmt.Fprintf(&log, "KDNET on the e1000e at busparams %s, host %s:%d", mm[1], kdnetHostIP, kdnetPort)
	case "syndbg":
		if !vm.HvSyndbg {
			return "", errors.New("syndbg needs a VM created with hv_syndbg=true (QEMU's synthetic debugger device; it blocks snapshots, so it is opt-in)")
		}
		out, err := run(`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kdnet.exe`)
		if err != nil {
			return "", err
		}
		if !strings.Contains(out, "busparams=VM") {
			return "", fmt.Errorf("kdnet.exe does not offer the hypervisor transport (was the VM created by this qfa version?):\n%s", out)
		}
		if _, err := run(bcd, "/dbgsettings", "net", "hostip:"+kdnetHostIP, fmt.Sprintf("port:%d", kdnetPort), "key:"+kdnetKey); err != nil {
			return "", err
		}
		// No busparams: KDNET then takes the hypervisor's synthetic
		// debugger, which hv-syndbg implements.
		_, _ = run(bcd, "/deletevalue", "{dbgsettings}", "busparams")
		log.WriteString("KDNET over the Hyper-V synthetic debugger (hv-syndbg)")
	default:
		return "", errors.New(`transport must be "com", "net" or "syndbg"`)
	}
	// Images with debugging off (stealth) need it on.
	if _, err := run(bcd, "/debug", "on"); err != nil {
		return "", err
	}
	if _, err := run(`C:\Windows\System32\shutdown.exe`, "/r", "/t", "0"); err != nil {
		return "", err
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_configured", Source: "qfa", Detail: log.String()})
	return log.String() + "; rebooting (wait for the guest agent, e.g. vm_status, before kd_attach)", nil
}

// bridgeCopy bridges a byte-stream link (serial, or stream-netdev frames).
func (k *KD) bridgeCopy() {
	go func() {
		var w io.Writer = kdTargetWriter{k}
		if k.Hypervisor && k.Transport == "com" {
			w = &kdcomFramer{w: w}
		}
		_, _ = io.Copy(w, k.host)
		k.close()
	}()
	go func() {
		var w io.Writer = countWriter{k.host, &k.toHost}
		if k.Hypervisor && k.Transport == "com" {
			w = &stateChangeTap{w: w, seen: &k.stateChange}
		}
		_, _ = io.Copy(w, k.target)
		k.close()
	}()
}

const syndbgTargetIP = "169.254.10.2"

var syndbgTargetMAC = net.HardwareAddr{0x52, 0x54, 0x00, 0x5d, 0xdb, 0x60}

// startSyndbgRelay runs "qfa-server syndbg-relay" in a sidecar container that
// shares the target VM container's network namespace, where QEMU's hv-syndbg
// sends UDP to 127.0.0.1:50000. The binary is copied into the VM's run dir
// (qfa-server is static) and the sidecar uses the VM's own image, so no
// extra image is needed. It returns a function that removes the sidecar.
func (m *Manager) startSyndbgRelay(ctx context.Context, vm *VM) (func(), error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(vm.RunDir(), "qfa-relay"), bin, 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(vm.RunDir(), "syndbg.sock"))
	st, err := m.cfg.Runtime.Inspect(ctx, vm.ContainerID)
	if err != nil {
		return nil, err
	}
	name := "qfa-syndbg-" + vm.ID
	_ = m.cfg.Runtime.Remove(ctx, name) // leftover from an earlier session
	cid, err := m.cfg.Runtime.Create(ctx, name, dockerapi.ContainerSpec{
		Image:      st.Image,
		Entrypoint: []string{runInGuest + "/qfa-relay"},
		Cmd:        []string{"syndbg-relay", fmt.Sprintf("127.0.0.1:%d", kdnetPort), runInGuest + "/syndbg.sock"},
		Labels:     map[string]string{"qfa.syndbg": vm.ID},
		HostConfig: dockerapi.HostConfig{
			Binds:       []string{vm.RunDir() + ":" + runInGuest},
			NetworkMode: "container:" + vm.ContainerID,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("syndbg relay: %w", err)
	}
	if err := m.cfg.Runtime.Start(ctx, cid); err != nil {
		_ = m.cfg.Runtime.Remove(ctx, cid)
		return nil, fmt.Errorf("syndbg relay: %w", err)
	}
	return func() { _ = m.cfg.Runtime.Remove(context.Background(), cid) }, nil
}

// winHelperPath is where qfa-winhelper.exe goes in a Windows VM: a directory
// named after its content hash, so each build is pushed once per VM.
func winHelperPath() string {
	sum := sha256.Sum256(winhelper.Exe)
	return fmt.Sprintf(`C:\qfa\helper\%x\qfa-winhelper.exe`, sum[:6])
}

// pushWinHelper makes sure the VM has this qfa-winhelper.exe and returns its
// path. A copy left by an earlier session is reused as is, even while
// Windows still holds its image locked (which it can do long after the
// process died).
func pushWinHelper(ctx context.Context, g *qga.Client) (string, error) {
	helper := winHelperPath()
	dir := helper[:strings.LastIndexByte(helper, '\\')]
	// Size check: an interrupted push must not pass for a good copy.
	res, err := g.Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c",
		"(if not exist " + dir + " mkdir " + dir + ") & for %I in (" + helper + ") do @echo size=%~zI"}, nil, 4096)
	if err != nil {
		return "", err
	}
	if strings.Contains(res.Stdout, fmt.Sprintf("size=%d", len(winhelper.Exe))) {
		// Complete; but a handle leaked by an interrupted push may still
		// hold it open, which makes it unexecutable. Try it.
		if _, err := g.Exec(ctx, helper, []string{"-h"}, nil, 4096); err == nil {
			return helper, nil
		}
	}
	// Write under a temporary name, then rename: the final name only ever
	// holds a complete file.
	tmp := fmt.Sprintf(`%s\push-%x.tmp`, dir, time.Now().UnixNano())
	if err := g.WriteFile(ctx, tmp, winhelper.Exe); err != nil {
		return "", fmt.Errorf("push qfa-winhelper.exe: %w", err)
	}
	res, err = g.Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "move /y " + tmp + " " + helper}, nil, 4096)
	if err != nil {
		return "", err
	}
	if res.ExitCode != nil && *res.ExitCode != 0 {
		// The final name is held open (e.g. by an agent handle leaked by
		// an interrupted push): run the complete temporary copy instead.
		exe := strings.TrimSuffix(tmp, ".tmp") + ".exe"
		res, err = g.Exec(ctx, `C:\Windows\System32\cmd.exe`, []string{"/c", "move /y " + tmp + " " + exe}, nil, 4096)
		if err != nil {
			return "", err
		}
		if res.ExitCode != nil && *res.ExitCode != 0 {
			return "", fmt.Errorf("rename %s: %s", tmp, strings.TrimSpace(res.Stdout+res.Stderr))
		}
		return exe, nil
	}
	return helper, nil
}

// waitAgent waits until a VM's guest agent answers a ping.
func waitAgent(ctx context.Context, vm *VM, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		err := vm.QGA().Ping(pctx)
		cancel()
		if err == nil || time.Now().After(deadline) || ctx.Err() != nil {
			return err
		}
		time.Sleep(3 * time.Second)
	}
}

// KDReboot reboots a Windows target with kd attached, so that the debugger
// is present while the kernel boots. PatchGuard only initializes when no
// debugger is attached at boot; with one, software breakpoints ("bp") in
// kernel code are safe (attached later, they lead to a 0x109 bugcheck
// minutes after). Boot-time breaks are resumed; the session stays attached.
func (m *Manager) KDReboot(ctx context.Context, id string, timeout time.Duration) error {
	vm, err := m.Get(id)
	if err != nil {
		return err
	}
	k := vm.kdSession()
	if k == nil || k.Transport == "dump" {
		return errors.New("kd is not attached to this VM's kernel")
	}
	if k.broken.Load() {
		if _, err := m.KDCommand(ctx, id, "g", 2*time.Second); err != nil {
			return err
		}
	}
	after := vm.Events.Last()
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "reboot_requested", Source: "qfa", Detail: "kd attached at boot"})
	if _, err := vm.QGA().Exec(ctx, `C:\Windows\System32\shutdown.exe`, []string{"/r", "/t", "0"}, nil, 4096); err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if ev := vm.Events.Wait(wctx, after, []string{"reset"}); ev == nil {
		return fmt.Errorf("no reset within %s", timeout)
	}
	for i := 0; wctx.Err() == nil; i++ {
		// A break during boot (an initial breakpoint, a debug print
		// asking for input) would hold the boot: look for kd's prompt.
		if i%5 == 4 {
			m.KDCommand(wctx, id, "", time.Second)
		}
		if k.broken.Load() {
			m.KDCommand(wctx, id, "g", 2*time.Second)
		}
		pctx, pcancel := context.WithTimeout(wctx, 5*time.Second)
		err := vm.QGA().Ping(pctx)
		pcancel()
		if err == nil {
			time.Sleep(5 * time.Second)
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("the guest agent did not answer within %s after the reboot", timeout)
}

// kdWhat prefixes event details of hypervisor sessions.
func kdWhat(hv bool) string {
	if hv {
		return "hypervisor: "
	}
	return ""
}

// kdHypervisorBoot reboots the target with kd on the hypervisor's port and
// breaks in while hvix64 starts: it answers a break-in then (and resuming
// from that break works), not reliably once Windows runs. A target whose
// agent does not answer (e.g. hung in an earlier hypervisor session) is
// reset.
func (m *Manager) kdHypervisorBoot(ctx context.Context, tvm *VM, k *KD) *KDResult {
	tvm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "reboot_requested", Source: "qfa",
		Detail: "hypervisor debugging attaches at boot"})
	after := tvm.Events.Last()
	reset := func() {
		if q, err := tvm.QMP(); err == nil {
			_ = q.Execute(ctx, "system_reset", nil, nil)
		}
	}
	qctx, qcancel := context.WithTimeout(ctx, 15*time.Second)
	_, err := tvm.QGA().Exec(qctx, `C:\Windows\System32\shutdown.exe`, []string{"/r", "/t", "0"}, nil, 4096)
	qcancel()
	if err != nil {
		reset()
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Minute)
	ev := tvm.Events.Wait(rctx, after, []string{"reset"})
	rcancel()
	if ev == nil {
		reset() // Windows did not get to restart
	}
	wctx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	defer cancel()
	k.cmdmu.Lock()
	defer k.cmdmu.Unlock()
	if k.netLike() {
		return m.kdBreakLocked(wctx, k)
	}
	// Send break-ins until hvix64 stops (its first state change): it may
	// talk before it checks for one, so traffic alone does not mean it
	// stopped (kdBreakLocked's test); and a break-in byte between packets
	// makes kdcom ask for a resend, so none may follow kd's handshake.
	k.cursor = k.con.End()
	k.stateChange.Store(false)
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for !k.stateChange.Load() {
			_ = k.writeTarget([]byte{kdBreakinByte})
			select {
			case <-done:
				return
			case <-wctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return m.kdWait(wctx, k, kdPromptRe)
}
