package mcpserver

import (
	"context"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/build"
	"qfa/internal/vmm"
)

type winDriverBuildIn struct {
	Src      string   `json:"src" jsonschema:"host directory (under a configured workspace) whose top-level .c files form the driver; DriverEntry is the entry point"`
	Name     string   `json:"name,omitempty" jsonschema:"driver/service name (default: directory name)"`
	Defines  []string `json:"defines,omitempty" jsonschema:"preprocessor defines, NAME or NAME=VALUE"`
	Libs     []string `json:"libs,omitempty" jsonschema:"extra import libraries besides ntoskrnl and hal, e.g. fltmgr, ndis"`
	KMDF     string   `json:"kmdf,omitempty" jsonschema:"build a KMDF driver against this framework version: 1.15 (Windows 10 1507+) ... 1.33 (Windows 11); your DriverEntry calls WdfDriverCreate as usual, qfa supplies the loader stub (FxDriverEntry)"`
	WaitSecs int      `json:"wait_s,omitempty" jsonschema:"wait this long for the build to finish (default 120, max 1800)"`
}

type winDriverLoadIn struct {
	VMID     string            `json:"vm_id" jsonschema:"Windows VM (test signing on, as in windows-11-dbg)"`
	BuildID  string            `json:"build_id" jsonschema:"build_windows_driver build id"`
	Params   map[string]uint32 `json:"params,omitempty" jsonschema:"REG_DWORD values written to the service key (the RegistryPath DriverEntry receives; its Parameters subkey for KMDF builds), like insmod parameters"`
	NoStart  bool              `json:"no_start,omitempty" jsonschema:"only copy and register the driver"`
	Verifier string            `json:"verifier,omitempty" jsonschema:"Driver Verifier for this driver: 'standard' (special pool, IRQL, pool tracking, I/O, deadlock, DMA, security, misc, DDI compliance), hex flags like '0x209bb', or 'off'. Changing it reboots the VM once (~1 min); later loads stay verified, and snapshots taken afterwards keep it. Verifier violations bugcheck (0xC4, 0xD6...): catch them with events_wait crash and analyze with kd_dump"`
	PnP      bool              `json:"pnp,omitempty" jsonschema:"load a PnP driver as the function driver of a root-enumerated test device (hardware id Root\\<name>, no INF needed): AddDevice/EvtDriverDeviceAdd and the PnP and power callbacks run; reloading removes the device, which unloads the driver"`
}

func (s *Server) registerWin() {
	addTool(s, &mcp.Tool{Name: "build_windows_driver", Description: "Cross-build a Windows kernel driver (x64) from C sources with clang/lld (llvm-mingw, mingw-w64 DDK headers), with a PDB for kd and a test signature. Artifacts: <name>.sys, <name>.pdb, qfa-test.crt. WDM by default; kmdf=1.xx for a KMDF driver (public WDF headers). Load it with win_driver_load; kd finds its PDB through qfa's symbol cache, where every successful build is published."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winDriverBuildIn) (*mcp.CallToolResult, *build.Status, error) {
			st, err := s.bld.StartWinDriver(ctx, build.WinDriverOptions{Src: in.Src, Name: in.Name, Defines: in.Defines, Libs: in.Libs, KMDF: in.KMDF})
			if err != nil {
				return nil, nil, err
			}
			return s.waitBuild(ctx, st.ID, in.WaitSecs, 120, 40)
		})

	addTool(s, &mcp.Tool{Name: "win_driver_load", Description: "Copy a built Windows driver into a VM, register it as a demand-start kernel service (re-pointing an existing one), write its params and start it (sc start). A crash in DriverEntry shows up as a 'bugcheck' event when kd is attached."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winDriverLoadIn) (*mcp.CallToolResult, *vmm.WinDriverLoadResult, error) {
			st, err := s.bld.Get(in.BuildID)
			if err != nil {
				return nil, nil, err
			}
			if st.Kind != "windriver" || st.State != "succeeded" {
				return nil, nil, fmt.Errorf("build %s is not a successful Windows driver build", in.BuildID)
			}
			img, err := os.ReadFile(st.Artifacts[st.Name+".sys"])
			if err != nil {
				return nil, nil, err
			}
			opts := vmm.WinDriverLoadOptions{
				Name: st.Name, Version: st.ID, Image: img, Params: in.Params, Start: !in.NoStart, PnP: in.PnP, Verifier: in.Verifier,
			}
			if st.KMDF != "" {
				opts.ParamsSubkey = "Parameters" // where WdfDriverOpenParametersRegistryKey looks
			}
			res, err := s.mgr.WinDriverLoad(ctx, in.VMID, opts)
			return nil, res, err
		})
}
