package mcpserver

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/devio"
	"qfa/internal/vmm"
)

type ioctlPointerIn struct {
	At   int    `json:"at" jsonschema:"offset in data where the 8-byte address of this memory goes"`
	Data string `json:"data,omitempty" jsonschema:"what is in it, hex bytes"`
	Text string `json:"text,omitempty" jsonschema:"or text"`
	Len  int    `json:"len,omitempty" jsonschema:"its size, when more than data (the rest is zeros)"`
}

type ioctlCallIn struct {
	Op       string           `json:"op,omitempty" jsonschema:"ioctl (default), read or write"`
	Code     string           `json:"code,omitempty" jsonschema:"ioctl: its number, hex, e.g. 0xc0105801 or 0x222000"`
	Data     string           `json:"data,omitempty" jsonschema:"the input, hex bytes in memory order (spaces allowed), e.g. '41 41 46 51 10000000'"`
	Text     string           `json:"text,omitempty" jsonschema:"or as text"`
	OutLen   int              `json:"out_len,omitempty" jsonschema:"room for output in bytes. Windows: the output buffer (default none). Linux ioctl: there is one buffer, for input and output, as big as the largest of data, out_len and the size in code"`
	Arg      string           `json:"arg,omitempty" jsonschema:"Linux: pass this number (hex) as the argument, not a buffer"`
	Pointers []ioctlPointerIn `json:"pointers,omitempty" jsonschema:"memory that data points to: qfa allocates it and puts its address in data"`
}

type ioctlIn struct {
	VMID         string        `json:"vm_id" jsonschema:"VM id"`
	Device       string        `json:"device" jsonschema:"Linux: the path, e.g. /dev/mydrv. Windows: the name or path (MyDrv, \\\\.\\MyDrv, \\Device\\MyDrv) or a device interface's {GUID}"`
	Calls        []ioctlCallIn `json:"calls" jsonschema:"made in order on one open handle, 1 to 256; one that fails does not stop the others"`
	Access       string        `json:"access,omitempty" jsonschema:"open the device for r, w, rw or, on Windows, none (default: rw, or what of these is allowed)"`
	UID          int           `json:"uid,omitempty" jsonschema:"Linux: open and call as this user id, e.g. 1000 (default 0, root). Windows calls are made as SYSTEM"`
	TimeoutMS    int           `json:"timeout_ms,omitempty" jsonschema:"for each call (default 10000, max 300000); one that takes longer is a hang, and the last"`
	MaxOut       int           `json:"max_out,omitempty" jsonschema:"bytes shown of each buffer (default 1024, max 65536, and 512 KiB for all calls together)"`
	Coverage     bool          `json:"coverage,omitempty" jsonschema:"Linux: report the kernel code that the calls reached (KCOV); needs a kernel built with preset fuzz"`
	Filter       string        `json:"filter,omitempty" jsonschema:"coverage: regexp on the source paths to report (default: the modules' files when module_builds is set, else everything)"`
	ModuleBuilds []string      `json:"module_builds,omitempty" jsonschema:"module builds, to resolve the coverage and a crash's stack"`
	CrashWaitS   *int          `json:"crash_wait_s,omitempty" jsonschema:"wait this long after the calls for a crash that shows late (default 2, max 60)"`
	Wait         *int          `json:"wait,omitempty" jsonschema:"wait up to this many seconds (default 30, 0: return the task at once, max 600); then follow it with task_info"`
}

func hexOrText(h, text string) ([]byte, error) {
	if h != "" && text != "" {
		return nil, fmt.Errorf("give data or text")
	}
	if text != "" {
		return []byte(text), nil
	}
	b, err := hex.DecodeString(strings.TrimPrefix(strings.Join(strings.Fields(h), ""), "0x"))
	if err != nil {
		return nil, fmt.Errorf("data is not hex bytes: %w", err)
	}
	return b, nil
}

func (in *ioctlCallIn) call() (devio.Call, error) {
	c := devio.Call{Op: in.Op, Out: in.OutLen}
	if c.Op == "" {
		c.Op = devio.Ioctl
	}
	if in.Code != "" {
		v, err := parseHex(in.Code)
		if err != nil || v > 1<<32-1 {
			return c, fmt.Errorf("code: %q is not a 32-bit hex number", in.Code)
		}
		c.Code = uint32(v)
	} else if c.Op == devio.Ioctl {
		return c, fmt.Errorf("give the ioctl's code")
	}
	if in.Arg != "" {
		v, err := parseHex(in.Arg)
		if err != nil {
			return c, fmt.Errorf("arg: %w", err)
		}
		c.Arg = &v
	}
	var err error
	if c.In, err = hexOrText(in.Data, in.Text); err != nil {
		return c, err
	}
	for i, p := range in.Pointers {
		b, err := hexOrText(p.Data, p.Text)
		if err != nil {
			return c, fmt.Errorf("pointer %d: %w", i, err)
		}
		c.Pointers = append(c.Pointers, devio.Pointer{At: p.At, Data: b, Len: p.Len})
	}
	return c, nil
}

func (s *Server) registerIoctl() {
	addTool(s, &mcp.Tool{Name: "ioctl_send", Description: "Send ioctls (Windows: DeviceIoControl), reads and writes to a driver's device in the guest, without writing a test program. Returns for each call the status (errno or NTSTATUS), the output buffer, memory it filled through pointers, bytes written past the end of a buffer, and with coverage the kernel code reached. If the guest crashes: which call did it, and crash_report's result; a call that never returns is a hang, on Linux with its kernel stack. The guest stays as the calls leave it: snapshot_save first to try again. A task. For many inputs: fuzz_run."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ioctlIn) (*mcp.CallToolResult, *vmm.Task, error) {
			o := vmm.IoctlOptions{Modules: in.ModuleBuilds, CrashWait: 2 * time.Second, Spec: devio.Spec{Device: in.Device, Access: in.Access, UID: in.UID,
				TimeoutMS: capInt(in.TimeoutMS, 10000, 300000), MaxOut: capInt(in.MaxOut, 1024, 65536), Coverage: in.Coverage}}
			if in.CrashWaitS != nil {
				o.CrashWait = time.Duration(min(max(*in.CrashWaitS, 0), 60)) * time.Second
			}
			for i := range in.Calls {
				c, err := in.Calls[i].call()
				if err != nil {
					return nil, nil, fmt.Errorf("call %d: %w", i, err)
				}
				o.Calls = append(o.Calls, c)
			}
			o.Cov.Filter = in.Filter
			if in.Coverage {
				var err error
				if o.Cov.ModuleDirs, o.Cov.ModuleSrcs, err = s.moduleBuilds(in.ModuleBuilds); err != nil {
					return nil, nil, err
				}
			}
			t, err := s.mgr.IoctlSend(ctx, in.VMID, o)
			if err != nil {
				return nil, nil, err
			}
			t, err = s.waitTask(ctx, t, collectWait(in.Wait))
			return nil, t, err
		})
}

// moduleBuilds gives the artifact and source directories of module builds.
func (s *Server) moduleBuilds(ids []string) (dirs, srcs []string, err error) {
	for _, id := range ids {
		st, err := s.bld.Get(id)
		if err != nil {
			return nil, nil, err
		}
		if st.Kind != "module" {
			return nil, nil, fmt.Errorf("build %s is not a module build", id)
		}
		dirs, srcs = append(dirs, st.ArtifactDir), append(srcs, st.Src)
	}
	return dirs, srcs, nil
}
