package vmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// Virtualization-Based Security (VBS) and the Secure Kernel.
//
// A VM created with vbs=true sees VT-x, so Windows can launch its hypervisor
// and, with VBS on, the Secure Kernel (securekernel.exe) in VTL1. NT's
// debugger (kd) cannot see VTL1, but QEMU's gdbstub sees every VTL: the
// Secure Kernel is debugged with gdb hardware breakpoints (dbg_break
// hardware=true) at addresses kd computes from the PDB once it knows where
// winload put the image. qfa finds that in the guest's memory (skfind.go).
// Should it not be there, winload prints the base to the boot debugger
// ("SecureKernel virtual image base = 0x... Image size = 0x...") when boot
// debugging is on.

const powershell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

// skBaseRe matches winload's boot debugger line.
var skBaseRe = regexp.MustCompile(`SecureKernel virtual image base = 0x([0-9A-Fa-f]+) Image size = 0x([0-9A-Fa-f]+)(?: Entry point = 0x([0-9A-Fa-f]+))?`)

// SecureKernel is where winload loaded securekernel.exe in the current boot.
type SecureKernel struct {
	Base  string `json:"base"`
	Size  string `json:"size"`
	Entry string `json:"entry,omitempty"`
	// CR3 is VTL1's page tables, for mem_read, mem_search and mem_translate.
	CR3       string `json:"cr3,omitempty"`
	PDB       string `json:"pdb,omitempty"`
	Timestamp string `json:"timestamp,omitempty"` // PE TimeDateStamp of the guest's securekernel.exe
	Seq       int64  `json:"event_seq"`           // the "securekernel" event
}

// parseSKLine returns the Secure Kernel's base, size and entry from a boot
// debugger line, or ok=false.
func parseSKLine(line string) (sk SecureKernel, ok bool) {
	mm := skBaseRe.FindStringSubmatch(line)
	if mm == nil {
		return sk, false
	}
	sk = SecureKernel{Base: "0x" + strings.ToLower(mm[1]), Size: "0x" + strings.ToLower(mm[2])}
	if mm[3] != "" {
		sk.Entry = "0x" + strings.ToLower(mm[3])
	}
	return sk, true
}

// noteSecureKernel records a Secure Kernel base seen on the kd console.
func (vm *VM) noteSecureKernel(line string) {
	sk, ok := parseSKLine(line)
	if !ok {
		return
	}
	ev := vm.Events.Publish(events.Event{Class: ClassDebug, Type: "securekernel", Source: "kd",
		Detail: "securekernel.exe loaded at " + sk.Base + " (size " + sk.Size + ")",
		Data:   map[string]any{"base": sk.Base, "size": sk.Size, "entry": sk.Entry}})
	sk.Seq = ev.Seq
	vm.mu.Lock()
	vm.sk = &sk
	vm.mu.Unlock()
}

// currentSK returns the Secure Kernel location of the current boot: nil if
// the guest reset since it was seen.
func (vm *VM) currentSK() *SecureKernel {
	vm.mu.Lock()
	sk := vm.sk
	vm.mu.Unlock()
	if sk == nil || len(vm.Events.Since(sk.Seq, []string{"reset"})) > 0 {
		return nil
	}
	c := *sk
	return &c
}

// VBSStatus is Windows' Device Guard state (Win32_DeviceGuard).
type VBSStatus struct {
	// Status: 0 off, 1 configured but not running, 2 running.
	Status     int    `json:"vbs_status"`
	StatusText string `json:"vbs"`
	// Available: 1 hypervisor support, 2 Secure Boot, 3 DMA protection,
	// 4 secure memory overwrite, 5 NX, 6 SMM mitigations, 7 MBEC/GMET...
	Available []int `json:"available_properties"`
	Required  []int `json:"required_properties"`
	// Running services: 1 Credential Guard, 2 HVCI, 3 System Guard...
	Services   []int  `json:"services_running"`
	Hypervisor bool   `json:"hypervisor_present"`
	Launch     string `json:"hypervisor_launch_type,omitempty"`
	BootDebug  bool   `json:"boot_debug"`
	HVCI       bool   `json:"hvci_configured"`
}

// VBSResult is returned by WinVBS.
type VBSResult struct {
	VBSStatus
	SecureKernel *SecureKernel `json:"secure_kernel,omitempty"`
	Message      string        `json:"message,omitempty"`
}

const vbsQuery = `$ErrorActionPreference='Stop'
$d = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard
$b = (& bcdedit /enum '{current}') -join "` + "`" + `n"
$h = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -Name Enabled -ErrorAction SilentlyContinue
[pscustomobject]@{
 status = [int]$d.VirtualizationBasedSecurityStatus
 available = @($d.AvailableSecurityProperties | ForEach-Object { [int]$_ })
 required = @($d.RequiredSecurityProperties | ForEach-Object { [int]$_ })
 services = @($d.SecurityServicesRunning | ForEach-Object { [int]$_ })
 hypervisor = [bool](Get-CimInstance Win32_ComputerSystem).HypervisorPresent
 launch = if ($b -match 'hypervisorlaunchtype\s+(\S+)') { $Matches[1] } else { '' }
 bootdebug = [bool]($b -match 'bootdebug\s+Yes')
 hvci = [bool]($h -and $h.Enabled -eq 1)
} | ConvertTo-Json -Compress`

// psRun runs a PowerShell script in a Windows guest and fails on a non-zero
// exit.
func psRun(ctx context.Context, vm *VM, script string, timeout time.Duration) (string, error) {
	return winRun(ctx, vm, "powershell", powershell, []string{"-NoProfile", "-NonInteractive", "-Command", script}, timeout)
}

// cmdRun is psRun for cmd, which starts in seconds where PowerShell takes
// minutes (emulated guests).
func cmdRun(ctx context.Context, vm *VM, line string, timeout time.Duration) (string, error) {
	return winRun(ctx, vm, "cmd", `C:\Windows\System32\cmd.exe`, []string{"/c", line}, timeout)
}

func winRun(ctx context.Context, vm *VM, name, path string, args []string, timeout time.Duration) (string, error) {
	timeout = vm.patience(timeout)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res, err := vm.QGA().Exec(cctx, path, args, nil, 256<<10)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	if res.TimedOut {
		return "", fmt.Errorf("%s did not finish in %s: is the guest still starting?", name, timeout)
	}
	if res.ExitCode == nil || *res.ExitCode != 0 {
		return "", fmt.Errorf("%s failed: %s", name, strings.TrimSpace(res.Stdout+"\n"+res.Stderr))
	}
	return res.Stdout, nil
}

// vbsState asks the guest for its Device Guard state: PowerShell, or
// qfa's helper where that takes minutes (but not over a stealth VM's COM1,
// which would take as long to carry it).
func (m *Manager) vbsState(ctx context.Context, vm *VM) (string, error) {
	if vm.Accel != "tcg" || vm.Stealth {
		return psRun(ctx, vm, vbsQuery, 2*time.Minute)
	}
	pctx, cancel := context.WithTimeout(ctx, vm.patience(2*time.Minute))
	defer cancel()
	helper, err := pushWinHelper(pctx, vm.QGA())
	if err != nil {
		return "", err
	}
	return winRun(ctx, vm, "qfa-winhelper", helper, []string{"vbs", "180"}, 2*time.Minute)
}

const (
	guardKey = `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard`
	hvciKey  = guardKey + `\Scenarios\HypervisorEnforcedCodeIntegrity`
)

// vbsScript is the cmd line that turns VBS on or off from the next boot on.
func vbsScript(on, hvci bool) string {
	set := func(key, name string, v bool) string {
		n := 0
		if v {
			n = 1
		}
		return fmt.Sprintf("reg add %s /v %s /t REG_DWORD /d %d /f", key, name, n)
	}
	if !on {
		// The registry alone is not enough: with the hypervisor on, Windows
		// starts the Secure Kernel all the same (seen on Windows 10 LTSC
		// 2021), with vsmlaunchtype off too.
		return set(guardKey, "EnableVirtualizationBasedSecurity", false) +
			" && (reg query " + hvciKey + " >nul 2>&1 && " + set(hvciKey, "Enabled", false) + " || ver >nul)" +
			" && bcdedit /set {current} hypervisorlaunchtype off"
	}
	// RequirePlatformSecurityFeatures=1 means "Secure Boot required":
	// qfa's Windows VMs boot without Secure Boot, so it would keep VBS
	// from starting. Leaving it out means "hypervisor support only".
	return set(guardKey, "EnableVirtualizationBasedSecurity", true) +
		" && (reg delete " + guardKey + " /v RequirePlatformSecurityFeatures /f >nul 2>&1 || ver >nul)" +
		" && " + set(hvciKey, "Enabled", hvci) +
		" && bcdedit /set {current} hypervisorlaunchtype auto"
}

func parseVBSStatus(out string) (st *VBSStatus, note string, err error) {
	var raw struct {
		Status     int    `json:"status"`
		Available  []int  `json:"available"`
		Required   []int  `json:"required"`
		Services   []int  `json:"services"`
		Hypervisor bool   `json:"hypervisor"`
		Launch     string `json:"launch"`
		BootDebug  bool   `json:"bootdebug"`
		HVCI       bool   `json:"hvci"`
		Note       string `json:"note"`
	}
	i := strings.Index(out, "{")
	if i < 0 {
		return nil, "", fmt.Errorf("unexpected Device Guard output: %q", strings.TrimSpace(out))
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out[i:])), &raw); err != nil {
		return nil, "", fmt.Errorf("Device Guard output: %w", err)
	}
	st = &VBSStatus{Status: raw.Status, Available: raw.Available, Required: raw.Required, Services: raw.Services,
		Hypervisor: raw.Hypervisor, Launch: raw.Launch, BootDebug: raw.BootDebug, HVCI: raw.HVCI}
	st.StatusText = [...]string{"off", "configured, not running", "running"}[min(max(st.Status, 0), 2)]
	for _, p := range []*[]int{&st.Available, &st.Required, &st.Services} {
		if *p == nil {
			*p = []int{}
		}
	}
	return st, raw.Note, nil
}

func kdBroken(vm *VM) bool {
	k := vm.kdSession()
	return k != nil && k.broken.Load()
}

func hasInt(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// WinVBSOptions configures WinVBS.
type WinVBSOptions struct {
	Action string // status (default) | enable | disable
	HVCI   bool   // enable: also turn on memory integrity (HVCI)
}

// WinVBS reports, enables or disables VBS in a Windows guest. enable and
// disable reboot the VM and wait for it.
func (m *Manager) WinVBS(ctx context.Context, id string, o WinVBSOptions) (*VBSResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("VBS is a Windows feature")
	}
	status := func() (*VBSResult, error) {
		out, err := m.vbsState(ctx, vm)
		if err != nil {
			return nil, err
		}
		st, note, err := parseVBSStatus(out)
		if err != nil {
			return nil, err
		}
		return &VBSResult{VBSStatus: *st, SecureKernel: vm.currentSK(), Message: note}, nil
	}
	var script, done string
	switch o.Action {
	case "", "status":
		return status()
	case "enable":
		if !vm.VBS {
			return nil, errors.New("this VM does not expose VT-x to Windows: create it with vbs=true (or profile securekernel)")
		}
		script = vbsScript(true, o.HVCI)
		done = "VBS enabled"
	case "disable":
		script = vbsScript(false, false)
		done = "VBS disabled"
	default:
		return nil, fmt.Errorf("unknown action %q (status, enable, disable)", o.Action)
	}
	if vm.kdSession() != nil {
		return nil, errors.New("kd is attached; kd_detach first (the reboot would stall in the debugger)")
	}
	if _, err := cmdRun(ctx, vm, script, 2*time.Minute); err != nil {
		return nil, err
	}
	start := time.Now()
	if err := m.winReboot(ctx, vm); err != nil {
		return nil, fmt.Errorf("%s, but the reboot did not complete: %w", done, err)
	}
	res, err := status()
	if err != nil {
		return nil, fmt.Errorf("%s and the guest rebooted, but its state could not be read: %w", done, err)
	}
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "vbs", Source: "qfa", Detail: "VBS " + res.StatusText})
	note := res.Message
	res.Message = fmt.Sprintf("%s; rebooted in %s", done, time.Since(start).Round(time.Second))
	if note != "" {
		res.Message += "; " + note
	}
	switch {
	case o.Action == "enable" && res.Status != 2 && note == "" && !hasInt(res.Available, 1):
		res.Message += "; VBS is not running: Windows reports no hypervisor support (is VT-x exposed? the host needs kvm_intel nested=1)"
	case o.Action == "enable" && res.Status != 2:
		res.Message += "; VBS is not running yet (see required_properties); it may need one more reboot"
	case o.Action == "disable" && res.Status == 2:
		res.Message += "; but VBS still runs: a policy or a UEFI lock may hold it on"
	}
	return res, nil
}

// SKOptions configures WinSecureKernel.
type SKOptions struct {
	// Symbols to resolve (securekernel!Name), e.g. IumInvokeSecureService.
	Symbols []string
	// Reboot, to read winload's report through kd, instead of looking in
	// memory.
	Reboot bool
	Wait   time.Duration // for the reboot (default 10 min)
}

// SKResult is returned by WinSecureKernel.
type SKResult struct {
	SecureKernel
	Symbols map[string]string `json:"symbols,omitempty"` // name -> address for dbg_break *ADDR hardware=true
	Missing []string          `json:"missing,omitempty"`
	Message string            `json:"message,omitempty"`
}

var kdSymRe = regexp.MustCompile("(?m)^([0-9a-f]{8}`[0-9a-f]{8})\\s+securekernel!(\\S+)")

// WinSecureKernel finds securekernel.exe in a VBS guest and resolves the
// given names to VTL1 addresses; with kd attached, it loads the symbols there
// too. Should memory not have it and kd be attached, boot debugging is turned
// on and the guest rebooted (kd stays attached and reads winload's line).
func (m *Manager) WinSecureKernel(ctx context.Context, id string, o SKOptions) (*SKResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("not a Windows VM")
	}
	kd := vm.kdSession()
	if kd != nil && kd.Transport == "dump" {
		kd = nil
	}
	if o.Reboot && kd == nil {
		return nil, errors.New("reboot reads winload's report through kd: kd_attach first, or leave reboot out")
	}
	if o.Wait <= 0 {
		o.Wait = 10 * time.Minute
	}
	for _, s := range o.Symbols {
		if !regexp.MustCompile(`^[A-Za-z_?*][A-Za-z0-9_@?$*]*$`).MatchString(s) {
			return nil, fmt.Errorf("invalid symbol %q", s)
		}
	}
	var msgs []string
	var sk *SecureKernel
	if !o.Reboot {
		if sk, msgs, err = m.findSecureKernel(ctx, vm); err != nil {
			if kd == nil || ctx.Err() != nil {
				return nil, err
			}
			sk, msgs = vm.currentSK(), []string{"not found in memory: " + err.Error()}
		}
	}
	if kd == nil {
		res := &SKResult{SecureKernel: *sk}
		if len(o.Symbols) > 0 {
			var notes []string
			if res.Symbols, res.Missing, notes, err = m.skSymbols(ctx, sk, o.Symbols); err != nil {
				notes = []string{"no symbols: " + err.Error()}
			}
			msgs = append(msgs, notes...)
		}
		res.Message = strings.Join(append(msgs, "read VTL1 with mem_read, mem_search and mem_translate cr3="+sk.CR3+"; break there with dbg_attach symbols=[{\"module\":\"securekernel\"}] + dbg_break location=securekernel!function"), "; ")
		return res, nil
	}
	if sk == nil {
		if kdBroken(vm) {
			if _, err := m.KDCommand(ctx, id, "g", 2*time.Second); err != nil {
				return nil, err
			}
		}
		if _, err := psRun(ctx, vm, `& bcdedit /set '{current}' bootdebug on | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit failed' }`, time.Minute); err != nil {
			return nil, fmt.Errorf("turn boot debugging on: %w", err)
		}
		after := vm.Events.Last()
		vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "reboot_requested", Source: "qfa", Detail: "to read the Secure Kernel's base"})
		if _, err := vm.QGA().Exec(ctx, `C:\Windows\System32\shutdown.exe`, []string{"/r", "/t", "0"}, nil, 4096); err != nil {
			return nil, err
		}
		wctx, cancel := context.WithTimeout(ctx, o.Wait)
		defer cancel()
		ev := vm.Events.Wait(wctx, after, []string{"securekernel"})
		if ev == nil {
			return nil, errors.New("winload did not report the Secure Kernel: is VBS running (win_vbs)? Boot debugging is on now; check kd_command output")
		}
		msgs = append(msgs, "rebooted with boot debugging to read winload's report")
		// Let the boot finish: the agent answers once Windows is up.
		for wctx.Err() == nil {
			pctx, pcancel := context.WithTimeout(wctx, 5*time.Second)
			err := vm.QGA().Ping(pctx)
			pcancel()
			if err == nil {
				break
			}
			time.Sleep(2 * time.Second)
		}
		if sk = vm.currentSK(); sk == nil {
			return nil, errors.New("the guest reset again after winload's report")
		}
	}
	res := &SKResult{SecureKernel: *sk}
	// The PE timestamp names the PDB on the symbol server; VTL1 memory is
	// unreadable from NT, so kd cannot read the header itself.
	if res.Timestamp == "" {
		if err := m.skStamp(ctx, vm, &res.SecureKernel); err != nil {
			return nil, err
		}
	}
	running := !kdBroken(vm)
	if r, err := m.KDBreak(ctx, id, time.Minute); err != nil {
		return nil, fmt.Errorf("break in: %w", err)
	} else if r.State != "broken" {
		return nil, errors.New("kd did not break in within a minute")
	}
	cmd := fmt.Sprintf(".reload /f securekernel.exe=%s,%s,%s", sk.Base, sk.Size, res.Timestamp)
	for _, s := range o.Symbols {
		cmd += "; x securekernel!" + s
	}
	out, err := m.KDCommand(ctx, id, cmd, 10*time.Minute)
	if err != nil {
		return nil, err
	}
	res.Symbols = map[string]string{}
	for _, mm := range kdSymRe.FindAllStringSubmatch(out.Output, -1) {
		res.Symbols[mm[2]] = "0x" + strings.ReplaceAll(mm[1], "`", "")
	}
	for _, s := range o.Symbols {
		if _, ok := res.Symbols[s]; !ok && !strings.ContainsAny(s, "*?") {
			res.Missing = append(res.Missing, s)
		}
	}
	if running {
		if _, err := m.KDCommand(ctx, id, "g", 2*time.Second); err != nil {
			return nil, err
		}
		msgs = append(msgs, "target resumed")
	}
	msgs = append(msgs, "kd has securekernel symbols loaded (x securekernel!..., ln ADDR); break in VTL1 with dbg_attach symbols=[{\"module\":\"securekernel\"}] + dbg_break location=securekernel!function")
	res.Message = strings.Join(msgs, "; ")
	return res, nil
}

// skStamp reads the timestamp of the guest's securekernel.exe.
func (m *Manager) skStamp(ctx context.Context, vm *VM, sk *SecureKernel) error {
	ts, err := psRun(ctx, vm, `$b = [IO.File]::ReadAllBytes("$env:windir\System32\securekernel.exe"); $p = [BitConverter]::ToInt32($b, 0x3c); '{0:x}' -f [BitConverter]::ToUInt32($b, $p + 8)`, time.Minute)
	if err != nil {
		return fmt.Errorf("read securekernel.exe's timestamp: %w", err)
	}
	sk.Timestamp = "0x" + strings.TrimSpace(ts)
	if _, err := strconv.ParseUint(strings.TrimPrefix(sk.Timestamp, "0x"), 16, 32); err != nil {
		return fmt.Errorf("unexpected timestamp %q", ts)
	}
	return nil
}

// KDConfigureHypervisor turns debugging of the Windows hypervisor (hvix64)
// on or off: serial on the target's COM3, which qfa bridges to a debugger
// VM (kd_attach target=hypervisor). It reboots the VM.
func (m *Manager) KDConfigureHypervisor(ctx context.Context, id string, on bool, transport string) (string, error) {
	vm, err := m.Get(id)
	if err != nil {
		return "", err
	}
	if vm.OS != "windows" {
		return "", errors.New("not a Windows VM")
	}
	if on && !vm.VBS {
		return "", errors.New("the Windows hypervisor needs VT-x: create the VM with vbs=true")
	}
	if vm.kdSessionOf(true) != nil {
		return "", errors.New("the hypervisor's kd is attached; kd_detach target=hypervisor first")
	}
	settings := `& bcdedit /hypervisorsettings serial debugport:3 baudrate:115200 | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit /hypervisorsettings failed' }
& bcdedit /deletevalue '{hypervisorsettings}' hypervisorbusparams 2>&1 | Out-Null`
	done := "hypervisor debugging on (COM3, 115200)"
	switch transport {
	case "", "com":
	case "net":
		if on && !vm.NoHyperV {
			return "", errors.New("the hypervisor's KDNET needs a VM created with vbs=true and no_hyperv=true: with QEMU's Hyper-V enlightenments hvix64 never sends on the e1000e (use transport com, or recreate the VM)")
		}
		if on {
			out, err := psRun(ctx, vm, `& 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kdnet.exe'`, time.Minute)
			if err != nil {
				return "", err
			}
			mm := kdnetBusRe.FindStringSubmatch(out)
			if mm == nil {
				return "", fmt.Errorf("kdnet.exe does not list the e1000e NIC:\n%s", out)
			}
			settings = fmt.Sprintf(`& bcdedit /hypervisorsettings net hostip:%s port:%d key:%s | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit /hypervisorsettings failed' }
& bcdedit /set '{hypervisorsettings}' hypervisorbusparams %s | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit hypervisorbusparams failed' }
& bcdedit /set '{hypervisorsettings}' hypervisordhcp no | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit hypervisordhcp failed' }`, kdnetHostIP, kdnetPort, kdnetKey, mm[1])
			done = fmt.Sprintf("hypervisor debugging on (KDNET on the e1000e at %s, host %s:%d)", mm[1], kdnetHostIP, kdnetPort)
		}
	default:
		return "", errors.New(`the hypervisor's transport is "com" or "net"`)
	}
	script := `$ErrorActionPreference='Stop'
` + settings + `
& bcdedit /set '{current}' hypervisordebug on | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit hypervisordebug failed' }
& bcdedit /set '{current}' hypervisorlaunchtype auto | Out-Null`
	if !on {
		script = `& bcdedit /set '{current}' hypervisordebug off | Out-Null; if ($LASTEXITCODE) { throw 'bcdedit failed' }`
		done = "hypervisor debugging off"
	}
	if _, err := psRun(ctx, vm, script, time.Minute); err != nil {
		return "", err
	}
	start := time.Now()
	if vm.kdSession() != nil {
		err = m.KDReboot(ctx, id, 10*time.Minute)
	} else {
		err = m.winReboot(ctx, vm)
	}
	if err != nil {
		return "", fmt.Errorf("%s, but the reboot did not complete: %w", done, err)
	}
	vm.Events.Publish(events.Event{Class: ClassDebug, Type: "kd_configured", Source: "qfa", Detail: done})
	return fmt.Sprintf("%s; rebooted in %s", done, time.Since(start).Round(time.Second)), nil
}

// snapMetaFile records, per snapshot, what QEMU's snapshot does not: the
// Secure Kernel location of the boot it captured, and whether gdb held the
// guest stopped when it was taken.
const snapMetaFile = "snapshot-meta.json"

// SnapMeta is qfa's record of a snapshot.
type SnapMeta struct {
	SK *SecureKernel `json:"sk,omitempty"`
	// DebugStop is set for a snapshot taken while gdb held the guest
	// stopped (e.g. at a VTL1 breakpoint): it restores paused there.
	DebugStop string `json:"debug_stop,omitempty"`
}

func (vm *VM) readSnapMeta() map[string]SnapMeta {
	out := map[string]SnapMeta{}
	if b, err := os.ReadFile(filepath.Join(vm.dir, snapMetaFile)); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}

// setSnapMeta records meta for snapshot name; the zero value removes it.
func (vm *VM) setSnapMeta(name string, meta SnapMeta) {
	all := vm.readSnapMeta()
	if _, ok := all[name]; !ok && meta == (SnapMeta{}) {
		return
	}
	if meta == (SnapMeta{}) {
		delete(all, name)
	} else {
		all[name] = meta
	}
	if b, err := json.Marshal(all); err == nil {
		_ = os.WriteFile(filepath.Join(vm.dir, snapMetaFile), b, 0o644)
	}
}

// restoreSnapSK makes the Secure Kernel location the one of the restored
// snapshot's boot, or unknown.
func (vm *VM) restoreSnapSK(meta SnapMeta) {
	sk := meta.SK
	if sk != nil {
		c := *sk
		c.Seq = vm.Events.Last() // valid until the next reset
		sk = &c
	}
	vm.mu.Lock()
	vm.sk = sk
	vm.mu.Unlock()
}
