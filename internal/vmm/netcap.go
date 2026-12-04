package vmm

// net_capture: packet capture of a VM's network interfaces with QEMU's
// filter-dump (no tool in the guest, nothing the guest can see), written as
// pcap into the VM's run directory and summarized.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"qfa/internal/pcap"
)

// NetCaptureOptions configures NetCapture.
type NetCaptureOptions struct {
	Action  string // start | stop | status (default: with Shell, all three around it)
	Netdev  string // default: the VM's only (or first) network backend
	Shell   string // capture around this guest command
	Timeout time.Duration
	Snaplen int // bytes kept per packet (default 256)
	List    int // packets listed in the summary (default 40)
}

// NetCaptureResult reports a capture.
type NetCaptureResult struct {
	Netdev  string         `json:"netdev"`
	Netdevs []string       `json:"netdevs,omitempty"` // the VM's network backends
	State   string         `json:"state"`             // capturing | stopped | none
	File    string         `json:"pcap_file,omitempty"`
	Summary *pcap.Summary  `json:"summary,omitempty"`
	Exec    *ExecResultLit `json:"exec,omitempty"`
	Message string         `json:"message,omitempty"`
}

var netdevLineRe = regexp.MustCompile(`(?m)^\s*\\ ([A-Za-z0-9_.-]+): index=\d+,type=(\w+)`)

// netdevs lists a VM's network backends ("info network").
func netdevs(ctx context.Context, vm *VM) ([]string, error) {
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	var out string
	if err := q.Execute(ctx, "human-monitor-command", map[string]any{"command-line": "info network"}, &out); err != nil {
		return nil, err
	}
	var l []string
	for _, m := range netdevLineRe.FindAllStringSubmatch(out, -1) {
		if m[2] != "nic" && m[2] != "hubport" {
			l = append(l, m[1])
		}
	}
	return l, nil
}

// NetCapture starts, stops or reports a capture, or captures around a
// command.
func (m *Manager) NetCapture(ctx context.Context, id string, o NetCaptureOptions) (*NetCaptureResult, error) {
	vm, err := m.Get(id)
	if err != nil {
		return nil, err
	}
	nds, err := netdevs(ctx, vm)
	if err != nil {
		return nil, err
	}
	res := &NetCaptureResult{Netdevs: nds}
	if len(nds) == 0 {
		return nil, errors.New("this VM has no network interface (created with network none): create one with network nat")
	}
	if o.Netdev == "" {
		o.Netdev = nds[0]
	}
	found := false
	for _, n := range nds {
		found = found || n == o.Netdev
	}
	if !found {
		return nil, fmt.Errorf("no netdev %q (have %s)", o.Netdev, strings.Join(nds, ", "))
	}
	res.Netdev = o.Netdev
	if o.Snaplen <= 0 {
		o.Snaplen = 256
	}
	if o.List <= 0 {
		o.List = 40
	}
	q, err := vm.QMP()
	if err != nil {
		return nil, err
	}
	fid := "qfa_cap_" + strings.ReplaceAll(o.Netdev, ".", "_")
	name := "capture-" + o.Netdev + ".pcap"
	file := filepath.Join(vm.RunDir(), name)
	capturing := func() bool {
		var objs []struct {
			Name string `json:"name"`
		}
		if q.Execute(ctx, "qom-list", map[string]any{"path": "/objects"}, &objs) != nil {
			return false
		}
		for _, x := range objs {
			if x.Name == fid {
				return true
			}
		}
		return false
	}
	start := func() error {
		if capturing() {
			return nil
		}
		_ = os.Remove(file)
		return q.Execute(ctx, "object-add", map[string]any{"qom-type": "filter-dump", "id": fid, "netdev": o.Netdev,
			"file": runInGuest + "/" + name, "maxlen": o.Snaplen}, nil)
	}
	stop := func() error {
		if !capturing() {
			return nil
		}
		return q.Execute(ctx, "object-del", map[string]any{"id": fid}, nil)
	}
	summarize := func() {
		f, err := os.Open(file)
		if err != nil {
			return
		}
		defer f.Close()
		res.File = file
		if s, err := pcap.Read(f, o.List); err == nil {
			res.Summary = s
		} else {
			res.Message = "pcap: " + err.Error()
		}
	}
	if o.Action == "" {
		if o.Shell == "" {
			o.Action = "status"
		} else {
			o.Action = "run"
		}
	}
	switch o.Action {
	case "start":
		if err := start(); err != nil {
			return nil, fmt.Errorf("filter-dump: %w", err)
		}
		res.State, res.File = "capturing", file
		res.Message = "capturing until net_capture action=stop"
	case "stop":
		if err := stop(); err != nil {
			return nil, err
		}
		res.State = "stopped"
		summarize()
	case "status":
		res.State = "none"
		if capturing() {
			res.State = "capturing"
		} else if _, err := os.Stat(file); err == nil {
			res.State = "stopped"
		}
		summarize()
	case "run":
		if o.Shell == "" {
			return nil, errors.New("action run needs shell")
		}
		if err := start(); err != nil {
			return nil, fmt.Errorf("filter-dump: %w", err)
		}
		if o.Timeout <= 0 {
			o.Timeout = 60 * time.Second
		}
		path, args := "/bin/sh", []string{"-c", o.Shell}
		if vm.OS == "windows" {
			path, args = "cmd.exe", []string{"/c", o.Shell}
		}
		ectx, cancel := context.WithTimeout(ctx, o.Timeout)
		r, eerr := vm.QGA().Exec(ectx, path, args, nil, 16<<10)
		cancel()
		time.Sleep(500 * time.Millisecond) // late replies
		if err := stop(); err != nil {
			return nil, err
		}
		if eerr != nil {
			res.Message = "command: " + eerr.Error()
		} else {
			res.Exec = &ExecResultLit{ExitCode: r.ExitCode, Stdout: r.Stdout, Stderr: r.Stderr, TimedOut: r.TimedOut}
		}
		res.State = "stopped"
		summarize()
	default:
		return nil, fmt.Errorf("action must be start, stop or status (or give shell), not %q", o.Action)
	}
	return res, nil
}
