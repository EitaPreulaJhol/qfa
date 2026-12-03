package vmm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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
	wctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if ev := vm.Events.Wait(wctx, after, []string{"reset"}); ev == nil {
		return errors.New("no reset within 5 minutes")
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
		time.Sleep(2 * time.Second)
	}
	return errors.New("guest agent did not come back within 5 minutes")
}
