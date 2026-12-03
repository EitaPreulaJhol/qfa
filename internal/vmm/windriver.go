package vmm

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"qfa/internal/events"
)

var (
	pnpInstanceRe = regexp.MustCompile(`(?m)^instance (\S+)`)
	pnpProblemRe  = regexp.MustCompile(`(?m)^problem (\d+)`)
	winSvcRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	winParamRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

// WinDriverLoadOptions configures WinDriverLoad.
type WinDriverLoadOptions struct {
	Name    string            // service name
	Version string            // tag for the file name (e.g. the build id)
	Image   []byte            // the signed .sys
	Params  map[string]uint32 // REG_DWORD values in the service key (DriverEntry's RegistryPath)
	// ParamsSubkey puts Params under <service key>\<ParamsSubkey> instead,
	// e.g. "Parameters" for KMDF (WdfDriverOpenParametersRegistryKey).
	ParamsSubkey string
	Start        bool
	// PnP loads the driver as the function driver of a root-enumerated
	// test device (hardware id Root\<Name>), without an INF: AddDevice /
	// EvtDriverDeviceAdd and the PnP/power callbacks run as on real
	// hardware. Reloading removes the device first, which unloads the
	// driver.
	PnP bool
	// Package installs the driver from its package instead (INF, signed
	// catalog, test certificate: file name -> content) on the device
	// Root\<Name>, through Windows setup as a vendor package installs:
	// the certificate is trusted (Root, TrustedPublisher), the catalog
	// verified, the INF's sections run (service, registry, WDF).
	Package map[string][]byte
	// Verifier sets up Driver Verifier for the driver before it starts:
	// "standard", hex flags ("0x209bb"), or "off". Changing it reboots the
	// VM once; "" leaves Verifier as it is.
	Verifier string
}

// WinDriverLoadResult reports what WinDriverLoad did.
type WinDriverLoadResult struct {
	Path    string `json:"path"`
	Output  string `json:"output"`
	Started bool   `json:"started"`
	// Device is the instance id of the test device (PnP loads).
	Device string `json:"device,omitempty"`
	// Verifier reports what was done about Driver Verifier.
	Verifier string `json:"verifier,omitempty"`
	Message  string `json:"message,omitempty"`
}

// WinDriverLoad copies a driver into a Windows VM, (re)registers it as a
// demand-start kernel service, writes its parameters and optionally starts
// it. Each version gets its own directory because Windows locks the image
// of a loaded driver.
func (m *Manager) WinDriverLoad(ctx context.Context, id string, o WinDriverLoadOptions) (*WinDriverLoadResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	if vm.OS != "windows" {
		return nil, errors.New("not a Windows VM")
	}
	if !winSvcRe.MatchString(o.Name) {
		return nil, fmt.Errorf("invalid service name %q", o.Name)
	}
	for k := range o.Params {
		if !winParamRe.MatchString(k) {
			return nil, fmt.Errorf("invalid parameter name %q", k)
		}
	}
	if o.Verifier != "" {
		if _, err := verifierFlags(o.Verifier); err != nil {
			return nil, err
		}
	}
	g := vm.QGA()
	cmd := func(c string, timeout time.Duration) (string, bool, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res, err := g.Exec(cctx, `C:\Windows\System32\cmd.exe`, []string{"/c", c}, nil, 16384)
		if err != nil {
			return "", false, err
		}
		return strings.TrimSpace(res.Stdout + res.Stderr), res.TimedOut, nil
	}
	// The file keeps the plain name (kd names the module after it, so
	// "bu name!DriverEntry" works); the directory carries the version.
	dirFor := func(v string) string { return `C:\qfa\drv\` + v }
	path := dirFor(o.Version) + `\` + o.Name + ".sys"
	if _, _, err := cmd(`if not exist `+dirFor(o.Version)+` mkdir `+dirFor(o.Version), 30*time.Second); err != nil {
		return nil, err
	}
	var log strings.Builder
	hwid := `Root\` + o.Name
	var pnpHelper string
	inf := o.Package != nil
	if o.PnP || inf {
		pnpHelperPath, err := pushWinHelper(ctx, g)
		if err != nil {
			return nil, err
		}
		pnpHelper = pnpHelperPath
		// Removing the test device unloads the driver.
		if out, _, err := cmd(pnpHelper+` devnode remove -hwid `+hwid, 60*time.Second); err != nil {
			return nil, err
		} else if out != "" {
			log.WriteString(out + "\n")
		}
	}
	// Stop a loaded instance first: Windows locks a loaded driver's file.
	if out, _, err := cmd(fmt.Sprintf(`sc query %s >nul 2>&1 && sc stop %s`, o.Name, o.Name), 30*time.Second); err == nil && strings.Contains(out, "STOP") {
		log.WriteString("stopped the loaded instance\n")
	}
	if inf {
		names := make([]string, 0, len(o.Package))
		for n := range o.Package {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if err := g.WriteFile(ctx, dirFor(o.Version)+`\`+n, o.Package[n]); err != nil {
				return nil, fmt.Errorf("copy %s: %w", n, err)
			}
		}
		// Trust the signing certificate: Root makes the chain valid,
		// TrustedPublisher installs without the "trust this publisher?" prompt.
		crt := dirFor(o.Version) + `\qfa-test.crt`
		out, _, err := cmd(`certutil -addstore -f Root `+crt+` >nul && certutil -addstore -f TrustedPublisher `+crt+` >nul && echo trusted`, 60*time.Second)
		if err != nil || !strings.Contains(out, "trusted") {
			return nil, fmt.Errorf("trusting the test certificate: %v %s", err, out)
		}
		path = dirFor(o.Version) + `\` + o.Name + ".inf"
	} else if err := g.WriteFile(ctx, path, o.Image); err != nil {
		// Still locked (e.g. a driver without DriverUnload cannot be
		// stopped): use a fresh file name; the old instance stays loaded.
		v := fmt.Sprintf("%s-%x", o.Version, time.Now().UnixNano())
		if _, _, err := cmd(`mkdir `+dirFor(v), 30*time.Second); err != nil {
			return nil, err
		}
		path = dirFor(v) + `\` + o.Name + ".sys"
		if err := g.WriteFile(ctx, path, o.Image); err != nil {
			return nil, fmt.Errorf("copy driver: %w", err)
		}
		log.WriteString("previous file is locked (driver still loaded?); using a new file name\n")
	}
	key := `HKLM\SYSTEM\CurrentControlSet\Services\` + o.Name
	if o.ParamsSubkey != "" {
		key += `\` + o.ParamsSubkey
	}
	if !inf { // the INF's AddService creates the service
		out, _, err := cmd(fmt.Sprintf(`sc query %s >nul 2>&1 && sc config %s binPath= %s || sc create %s type= kernel start= demand binPath= %s`,
			o.Name, o.Name, path, o.Name, path), 60*time.Second)
		if err != nil {
			return nil, err
		}
		log.WriteString(out + "\n")
	}
	names := make([]string, 0, len(o.Params))
	for k := range o.Params {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out, _, err := cmd(fmt.Sprintf(`reg add %s /v %s /t REG_DWORD /d %d /f`, key, k, o.Params[k]), 30*time.Second)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&log, "%s=%d: %s\n", k, o.Params[k], out)
	}
	res := &WinDriverLoadResult{Path: path}
	if o.Verifier != "" {
		flags, err := verifierFlags(o.Verifier)
		if err != nil {
			return nil, err
		}
		msg, err := m.winVerifier(ctx, vm, o.Name+".sys", flags)
		if err != nil {
			return nil, err
		}
		res.Verifier = msg
	}
	if inf && !o.Start {
		out, _, err := cmd(`pnputil /add-driver `+path, 120*time.Second)
		if err != nil {
			return nil, err
		}
		log.WriteString(out)
	}
	if o.Start && (o.PnP || inf) {
		vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "driver_start", Source: "qfa", Detail: o.Name + " " + path + " (PnP, " + hwid + ")"})
		create := fmt.Sprintf(`%s devnode create -hwid %s -service %s`, pnpHelper, hwid, o.Name)
		if inf {
			create = fmt.Sprintf(`%s devnode create -hwid %s -inf %s`, pnpHelper, hwid, path)
		}
		out, timedOut, err := cmd(create, 120*time.Second)
		switch {
		case err != nil:
			res.Message = "creating the test device failed: " + err.Error() + " (if the guest agent stopped answering, AddDevice/start may have crashed the system: check events_wait crash or kd)"
		case timedOut:
			res.Message = "the device did not start within 120s: installation, AddDevice or a PnP/power callback may be hung, or the system bugchecked"
		default:
			log.WriteString(out)
			if mm := pnpInstanceRe.FindStringSubmatch(out); mm != nil {
				res.Device = mm[1]
			}
			mm := pnpProblemRe.FindStringSubmatch(out)
			res.Started = mm != nil && mm[1] == "0"
			if !res.Started {
				res.Message = "device did not start; see output (an INF install failure is detailed in C:\\Windows\\INF\\setupapi.dev.log; problem 10 = start failed, e.g. AddDevice or EvtDevicePrepareHardware returned an error; 31 = driver failed to load; 52 = signature rejected)"
			}
		}
	} else if o.Start {
		vm.Events.Publish(events.Event{Class: events.ClassInfo, Type: "driver_start", Source: "qfa", Detail: o.Name + " " + path})
		out, timedOut, err := cmd("sc start "+o.Name, 20*time.Second)
		switch {
		case err != nil:
			res.Message = "sc start failed: " + err.Error() + " (if the guest agent stopped answering, the driver may have crashed the system: check events_wait crash or kd)"
		case timedOut:
			res.Message = "sc start did not return within 20s: DriverEntry may be hung or the system bugchecked (check events_wait crash or kd)"
		default:
			log.WriteString(out)
			res.Started = strings.Contains(out, "RUNNING")
			if !res.Started {
				res.Message = "driver did not start; see output (577 = signature rejected, 487 = bad image layout, 2 = file not found)"
			}
		}
	}
	res.Output = strings.TrimSpace(log.String())
	return res, nil
}
