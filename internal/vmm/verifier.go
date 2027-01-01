package vmm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"qfa/internal/events"
)

// verifierStandard is what "verifier /standard" enables: special pool,
// IRQL checking, pool tracking, I/O verification, deadlock detection, DMA
// checking, security checks, miscellaneous checks, DDI compliance.
const verifierStandard = 0x209BB

var (
	verifierFlagsRe   = regexp.MustCompile(`Verifier Flags: 0x([0-9a-fA-F]+)`)
	verifierDriversRe = regexp.MustCompile(`(?s)Verified Drivers:\s*\n(.*)`)
)

// parseVerifierSettings reads "verifier /querysettings": the flags and the
// drivers set up for verification (effective from the next boot on).
func parseVerifierSettings(out string) (uint32, []string) {
	var flags uint32
	if m := verifierFlagsRe.FindStringSubmatch(out); m != nil {
		v, _ := strconv.ParseUint(m[1], 16, 32)
		flags = uint32(v)
	}
	var drivers []string
	if m := verifierDriversRe.FindStringSubmatch(out); m != nil {
		for _, l := range strings.Split(m[1], "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.EqualFold(l, "None") {
				continue
			}
			drivers = append(drivers, strings.ToLower(strings.Fields(l)[0]))
		}
	}
	return flags, drivers
}

// verifierFlags parses a win_driver_load verifier setting: "standard",
// "off", or a flags value such as "0x209bb".
func verifierFlags(s string) (uint32, error) {
	switch strings.ToLower(s) {
	case "standard":
		return verifierStandard, nil
	case "off":
		return 0, nil
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(s), "0x"), 16, 32)
	if err != nil || v == 0 {
		return 0, fmt.Errorf(`verifier must be "standard", "off" or hex flags like "0x209bb", not %q`, s)
	}
	return uint32(v), nil
}

// winVerifier makes Driver Verifier check sys (e.g. "mydrv.sys") with
// flags, or stops verifying it (flags 0). Driver Verifier's persistent
// settings take effect at boot, so the VM reboots when they change; once
// set, every later load of a driver with that file name is verified, and
// snapshots taken afterwards keep it. ("verifier /dif ... /now" would avoid
// the reboot, but it accepts only drivers already loaded and is dropped
// when they unload, which is useless for a driver under development.)
func (m *Manager) winVerifier(ctx context.Context, vm *VM, sys string, flags uint32) (string, error) {
	const exe = `C:\Windows\System32\verifier.exe`
	g := vm.QGA()
	run := func(args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := g.Exec(cctx, exe, args, nil, 65536)
		if err != nil {
			return "", err
		}
		return res.Stdout + res.Stderr, nil
	}
	out, err := run("/querysettings")
	if err != nil {
		return "", err
	}
	cur, drivers := parseVerifierSettings(out)
	sys = strings.ToLower(sys)
	var others []string
	listed := false
	for _, d := range drivers {
		if d == sys {
			listed = true
		} else {
			others = append(others, d)
		}
	}
	switch {
	case flags == 0 && !listed:
		return "Driver Verifier is not set up for " + sys, nil
	case flags != 0 && listed && cur == flags:
		return fmt.Sprintf("Driver Verifier already checks %s (flags 0x%x)", sys, flags), nil
	}
	var msg string
	if flags == 0 {
		if len(others) == 0 {
			out, err = run("/reset")
		} else {
			out, err = run(append([]string{"/flags", fmt.Sprintf("0x%x", cur), "/driver"}, others...)...)
		}
		msg = "Driver Verifier turned off for " + sys
	} else {
		// One flag set for all verified drivers: the new flags apply to the
		// drivers already listed too.
		out, err = run(append([]string{"/flags", fmt.Sprintf("0x%x", flags), "/driver", sys}, others...)...)
		msg = fmt.Sprintf("Driver Verifier set up for %s (flags 0x%x)", sys, flags)
	}
	if err != nil {
		return "", err
	}
	if s := strings.ToLower(out); strings.Contains(s, "error") || strings.Contains(s, "invalid") {
		return "", fmt.Errorf("verifier: %s", strings.TrimSpace(out))
	}
	start := time.Now()
	if err := m.winReboot(ctx, vm); err != nil {
		return "", fmt.Errorf("%s, but the reboot did not complete: %w", msg, err)
	}
	return fmt.Sprintf("%s; rebooted in %s", msg, time.Since(start).Round(time.Second)), nil
}

// winReboot reboots a Windows VM through the guest agent and waits until
// the agent answers again after the reset.
func (m *Manager) winReboot(ctx context.Context, vm *VM) error {
	if vm.kdSession() != nil {
		return errors.New("kd is attached; kd_detach first (a reboot would stall in the debugger)")
	}
	g := vm.QGA()
	after := vm.Events.Last()
	vm.Events.Publish(events.Event{Class: events.ClassLifecycle, Type: "reboot_requested", Source: "qfa"})
	if _, err := g.Exec(ctx, `C:\Windows\System32\shutdown.exe`, []string{"/r", "/t", "0"}, nil, 4096); err != nil {
		return err
	}
	wait := vm.patience(5 * time.Minute)
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	switch ev := vm.Events.Wait(wctx, after, []string{"reset", "qmp_disconnected"}); {
	case ctx.Err() != nil:
		return ctx.Err()
	case ev == nil:
		return fmt.Errorf("no reset within %s", wait)
	case ev[0].Type != "reset":
		return fmt.Errorf("VM %s stopped instead of rebooting", vm.ID)
	}
	for wctx.Err() == nil {
		pctx, pcancel := context.WithTimeout(wctx, 5*time.Second)
		err := g.Ping(pctx)
		pcancel()
		if err == nil {
			// The agent starts before the service control manager is
			// fully up; give the boot a moment more.
			time.Sleep(5 * time.Second)
			return nil
		}
		if _, err := vm.QMP(); err != nil {
			return fmt.Errorf("VM %s stopped while it booted", vm.ID)
		}
		time.Sleep(2 * time.Second)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("guest agent did not come back within %s", wait)
}

// verifierFlagNames are Driver Verifier's flags ("verifier /querysettings").
var verifierFlagNames = map[string]uint32{
	"special_pool": 0x1, "irql": 0x2, "low_resources": 0x4, "pool_tracking": 0x8, "io": 0x10,
	"deadlock": 0x20, "dma": 0x80, "security": 0x100, "force_pending_io": 0x200, "irp_logging": 0x400,
	"misc": 0x800, "mdl_stack": 0x2000, "mdl_driver": 0x4000, "power_delay_fuzzing": 0x8000,
	"miniport": 0x10000, "ddi": 0x20000, "systematic_low_resources": 0x40000, "ddi_additional": 0x80000,
	"ndis": 0x200000, "sync_delay_fuzzing": 0x800000, "vm_switch": 0x1000000, "code_integrity": 0x2000000,
}

// parseVerifierFlagList reads "standard", hex flags or a list of names
// ("standard,low_resources").
func parseVerifierFlagList(s string) (uint32, error) {
	var f uint32
	for _, p := range strings.Split(strings.ToLower(s), ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if v, ok := verifierFlagNames[p]; ok {
			f |= v
			continue
		}
		v, err := verifierFlags(p)
		if err != nil {
			names := make([]string, 0, len(verifierFlagNames))
			for n := range verifierFlagNames {
				names = append(names, n)
			}
			sort.Strings(names)
			return 0, fmt.Errorf("unknown verifier flag %q: use standard, hex flags or names: %s", p, strings.Join(names, ", "))
		}
		f |= v
	}
	if f == 0 {
		return 0, errors.New("no verifier flags")
	}
	return f, nil
}

func verifierFlagList(f uint32) []string {
	var out []string
	for n, v := range verifierFlagNames {
		if f&v != 0 {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// WinVerifierOptions configures WinVerifier.
type WinVerifierOptions struct {
	Action  string   // query | set | off
	Drivers []string // e.g. mydrv.sys; set: these replace the verified list; off: these leave it (none: all)
	Flags   string   // set: "standard", hex, or names
	// FaultProbability (set, with low_resources): chance per allocation, in
	// 1/10000, that Driver Verifier fails it (default 600 = 6%).
	FaultProbability int
	PoolTags         string // set, low_resources: only allocations with these tags fail (e.g. "Qfa*")
}

// WinVerifierResult is Driver Verifier's state.
type WinVerifierResult struct {
	Flags    string           `json:"flags"`
	Names    []string         `json:"flag_names,omitempty"`
	Drivers  []string         `json:"drivers"`              // set up (effective from boot)
	Stats    map[string]int64 `json:"stats,omitempty"`      // "verifier /query" counters, e.g. PoolAllocationsFailedDeliberately
	PerDrv   []map[string]any `json:"per_driver,omitempty"` // per verified driver: loads, pool use...
	Rebooted bool             `json:"rebooted,omitempty"`
	Message  string           `json:"message,omitempty"`
}

var (
	// Two formats: Windows 10/11 ("Raise IRQLs:   0", "MODULE: x.sys (load: 1
	// / unload: 0)", per-driver "( nonpaged / paged )" pairs) and older
	// ones ("RaiseIrqls: 0", "Name: x.sys, loads: 1, unloads: 0").
	verifierStatRe = regexp.MustCompile(`(?m)^\s*([A-Za-z][A-Za-z /]*?):\s+(\d+)\s*\r?$`)
	verifierPairRe = regexp.MustCompile(`(?m)^\s*([A-Za-z][A-Za-z ]*?):\s+\(\s*(\d+)\s*/\s*(\d+)\s*\)\s*\r?$`)
	verifierDrvRe  = regexp.MustCompile(`(?m)^\s*(?:MODULE: (\S+) \(load: (\d+) / unload: (\d+)\)|Name: (\S+), loads: (\d+), unloads: (\d+))`)
)

// statKey makes "Pool Allocations Failed Deliberately" a JSON-friendly key.
func statKey(s string) string {
	return strings.NewReplacer(" ", "", "/", "").Replace(s)
}

// parseVerifierQuery reads "verifier /query": global counters, and per
// verified driver its loads and pool use.
func parseVerifierQuery(out string) (map[string]int64, []map[string]any) {
	stats := map[string]int64{}
	var drv []map[string]any
	blocks := verifierDrvRe.FindAllStringSubmatchIndex(out, -1)
	head := out
	if len(blocks) > 0 {
		head = out[:blocks[0][0]]
	}
	for _, m := range verifierStatRe.FindAllStringSubmatch(head, -1) {
		v, _ := strconv.ParseInt(m[2], 10, 64)
		stats[statKey(m[1])] = v
	}
	for i, b := range blocks {
		end := len(out)
		if i+1 < len(blocks) {
			end = blocks[i+1][0]
		}
		g := func(k int) string {
			if b[2*k] < 0 {
				return ""
			}
			return out[b[2*k]:b[2*k+1]]
		}
		name, loads, unloads := g(1), g(2), g(3)
		if name == "" {
			name, loads, unloads = g(4), g(5), g(6)
		}
		d := map[string]any{"name": strings.ToLower(name)}
		d["loads"], _ = strconv.Atoi(loads)
		d["unloads"], _ = strconv.Atoi(unloads)
		body := out[b[1]:end]
		for _, m := range verifierStatRe.FindAllStringSubmatch(body, -1) {
			v, _ := strconv.ParseInt(m[2], 10, 64)
			d[statKey(m[1])] = v
		}
		for _, m := range verifierPairRe.FindAllStringSubmatch(body, -1) {
			np, _ := strconv.ParseInt(m[2], 10, 64)
			pg, _ := strconv.ParseInt(m[3], 10, 64)
			d[statKey(m[1])+"NonPaged"], d[statKey(m[1])+"Paged"] = np, pg
		}
		drv = append(drv, d)
	}
	return stats, drv
}

var sysNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}\.sys$`)

// WinVerifier queries or changes Driver Verifier's settings. Changes take
// effect at boot: the VM reboots (through its guest agent) when they change.
func (m *Manager) WinVerifier(ctx context.Context, id string, o WinVerifierOptions) (*WinVerifierResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("win_verifier is for Windows guests; on Linux, fault_inject and the kasan/lockdep presets do this")
	}
	for i, d := range o.Drivers {
		d = strings.ToLower(strings.TrimSpace(d))
		if !strings.HasSuffix(d, ".sys") {
			d += ".sys"
		}
		if !sysNameRe.MatchString(d) {
			return nil, fmt.Errorf("invalid driver name %q", d)
		}
		o.Drivers[i] = d
	}
	const exe = `C:\Windows\System32\verifier.exe`
	run := func(args ...string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		res, err := vm.QGA().Exec(cctx, exe, args, nil, 256<<10)
		if err != nil {
			return "", fmt.Errorf("verifier %s: %w", strings.Join(args, " "), err)
		}
		return res.Stdout + res.Stderr, nil
	}
	state := func(r *WinVerifierResult) error {
		out, err := run("/querysettings")
		if err != nil {
			return err
		}
		f, drivers := parseVerifierSettings(out)
		r.Flags, r.Names, r.Drivers = fmt.Sprintf("0x%x", f), verifierFlagList(f), drivers
		if r.Drivers == nil {
			r.Drivers = []string{}
		}
		if q, err := run("/query"); err == nil {
			r.Stats, r.PerDrv = parseVerifierQuery(q)
		}
		return nil
	}
	res := &WinVerifierResult{}
	if err := state(res); err != nil {
		return nil, err
	}
	var args [][]string
	var want uint32
	switch o.Action {
	case "", "query":
		if len(res.Drivers) == 0 {
			res.Message = "Driver Verifier is off"
		}
		return res, nil
	case "set":
		if len(o.Drivers) == 0 {
			return nil, errors.New("set needs drivers")
		}
		flags, err := parseVerifierFlagList(o.Flags)
		if err != nil {
			return nil, err
		}
		want = flags
		if flags&(0x4|0x40000) != 0 {
			p := o.FaultProbability
			if p <= 0 {
				p = 600
			}
			tags := o.PoolTags
			if tags == "" {
				tags = `""`
			}
			// probability, pool tags, applications (all), delay in
			// minutes after boot before failures start.
			// /faults sets the flags to low resources alone: it goes
			// first, and /flags then sets them all (the fault settings
			// stay).
			args = append(args, []string{"/faults", strconv.Itoa(min(p, 10000)), tags, `""`, "0"})
		}
		args = append(args, append([]string{"/flags", fmt.Sprintf("0x%x", flags), "/driver"}, o.Drivers...))
	case "off":
		var keep []string
		for _, d := range res.Drivers {
			drop := len(o.Drivers) == 0
			for _, x := range o.Drivers {
				drop = drop || x == d
			}
			if !drop {
				keep = append(keep, d)
			}
		}
		if len(keep) == len(res.Drivers) {
			res.Message = "nothing to turn off"
			return res, nil
		}
		if len(keep) == 0 {
			args = append(args, []string{"/reset"})
		} else {
			cur, _ := strconv.ParseUint(strings.TrimPrefix(res.Flags, "0x"), 16, 32)
			args = append(args, append([]string{"/flags", fmt.Sprintf("0x%x", cur), "/driver"}, keep...))
		}
	default:
		return nil, fmt.Errorf("action must be query, set or off, not %q", o.Action)
	}
	if vm.kdSession() != nil {
		return nil, errors.New("kd is attached; kd_detach first (the reboot would stall in the debugger)")
	}
	for _, a := range args {
		out, err := run(a...)
		if err != nil {
			return nil, err
		}
		if s := strings.ToLower(out); strings.Contains(s, "error") || strings.Contains(s, "invalid") || strings.Contains(s, "usage") {
			return nil, fmt.Errorf("verifier %s: %s", strings.Join(a, " "), strings.TrimSpace(out))
		}
	}
	start := time.Now()
	if err := m.winReboot(ctx, vm); err != nil {
		return nil, fmt.Errorf("settings changed, but the reboot did not complete: %w", err)
	}
	res = &WinVerifierResult{Rebooted: true}
	if err := state(res); err != nil {
		return nil, err
	}
	res.Message = fmt.Sprintf("settings applied; rebooted in %s", time.Since(start).Round(time.Second))
	if got, _ := strconv.ParseUint(strings.TrimPrefix(res.Flags, "0x"), 16, 32); want != 0 && uint32(got) != want {
		res.Message += fmt.Sprintf("; but Windows reports flags %s, not the 0x%x asked for", res.Flags, want)
	}
	return res, nil
}
