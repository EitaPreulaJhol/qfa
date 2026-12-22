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
	Src       string   `json:"src" jsonschema:"host directory (under a configured workspace) whose top-level .c files (toolchain wdk: and .cpp, .cc, .cxx) form the driver; DriverEntry (C++: extern \"C\") is the entry point"`
	Name      string   `json:"name,omitempty" jsonschema:"driver/service name (default: directory name)"`
	Defines   []string `json:"defines,omitempty" jsonschema:"preprocessor defines, NAME or NAME=VALUE"`
	Libs      []string `json:"libs,omitempty" jsonschema:"extra import libraries besides ntoskrnl and hal, e.g. fltmgr, ndis; with toolchain wdk also in directories, e.g. spb/1.1/spbcxstubs"`
	KMDF      string   `json:"kmdf,omitempty" jsonschema:"build a KMDF driver against this framework version: 1.15 (Windows 10 1507+) ... 1.33 (Windows 11), with toolchain wdk also 1.35; your DriverEntry calls WdfDriverCreate as usual, qfa supplies the loader stub (FxDriverEntry)"`
	Toolchain string   `json:"toolchain,omitempty" jsonschema:"mingw (mingw-w64's DDK headers, C only) or wdk (Microsoft's WDK, SDK and C++ library headers; C and C++). Default: wdk when there are C++ sources, else mingw. wdk needs an image that is built once with make wdk-image"`
	WaitSecs  int      `json:"wait_s,omitempty" jsonschema:"wait this long for the build to finish (default 120, max 1800)"`
}

type winDriverLoadIn struct {
	VMID     string            `json:"vm_id" jsonschema:"Windows VM (test signing on, as in windows-11-dbg)"`
	BuildID  string            `json:"build_id" jsonschema:"build_windows_driver build id"`
	Params   map[string]uint32 `json:"params,omitempty" jsonschema:"REG_DWORD values written to the service key (the RegistryPath DriverEntry receives; its Parameters subkey for KMDF builds), like insmod parameters"`
	NoStart  bool              `json:"no_start,omitempty" jsonschema:"only copy and register the driver"`
	Verifier string            `json:"verifier,omitempty" jsonschema:"Driver Verifier for this driver: 'standard' (special pool, IRQL, pool tracking, I/O, deadlock, DMA, security, misc, DDI compliance), hex flags like '0x209bb', or 'off'. Changing it reboots the VM once (~1 min); later loads stay verified, and snapshots taken afterwards keep it. Verifier violations bugcheck (0xC4, 0xD6...): catch them with events_wait crash and analyze with kd_dump"`
	INF      bool              `json:"inf,omitempty" jsonschema:"install the build's driver package (generated or source INF + catalog signed with the test certificate) through Windows setup, as a vendor package installs, on the device Root\\<name>: the certificate is trusted, the catalog checked, the INF's service/registry/WDF sections run. Implies a PnP load; with no_start the package is only staged (pnputil /add-driver)"`
	PnP      bool              `json:"pnp,omitempty" jsonschema:"load a PnP driver as the function driver of a root-enumerated test device (hardware id Root\\<name>, no INF needed): AddDevice/EvtDriverDeviceAdd and the PnP and power callbacks run; reloading removes the device, which unloads the driver"`
}

func (s *Server) registerWin() {
	addTool(s, &mcp.Tool{Name: "win_verifier", Description: "Driver Verifier on a Windows VM, beyond win_driver_load's verifier option: query the settings and the run-time counters (allocations failed on purpose, IRQL raises, per-driver pool use); set flags for one or more drivers already installed, by name (standard, special_pool, irql, pool_tracking, io, deadlock, dma, misc, ddi, low_resources, systematic_low_resources, power_delay_fuzzing, sync_delay_fuzzing, force_pending_io...) or hex; low_resources fails a share of the drivers' allocations (fault_probability, in 1/10000; pool_tags) to exercise their error paths; off. Changes take effect at boot: the VM reboots (~1 min). Violations bugcheck: events_wait crash, then kd_dump and crash_report."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winVerifierIn) (*mcp.CallToolResult, *vmm.WinVerifierResult, error) {
			r, err := s.mgr.WinVerifier(ctx, in.VMID, vmm.WinVerifierOptions{Action: in.Action, Drivers: in.Drivers, Flags: in.Flags, FaultProbability: in.FaultProbability, PoolTags: in.PoolTags})
			return nil, r, err
		})

	addTool(s, &mcp.Tool{Name: "build_windows_driver", Description: "Cross-build a Windows kernel driver (x64) from C or C++ sources with clang/lld (mingw-w64 DDK headers or, for C++, Microsoft's WDK), with a PDB for kd and a test signature. Artifacts: <name>.sys, <name>.pdb, qfa-test.crt, and a driver package: <name>.inf (the source's own .inf if there is one, else generated for a root-enumerated device Root\\<name>, with KMDF sections for kmdf builds) and <name>.cat, a catalog signed with the test certificate. WDM by default; kmdf=1.xx for a KMDF driver (public WDF headers). Load it with win_driver_load; kd finds its PDB through qfa's symbol cache, where every successful build is published."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in winDriverBuildIn) (*mcp.CallToolResult, *build.Status, error) {
			st, err := s.bld.StartWinDriver(ctx, build.WinDriverOptions{Src: in.Src, Name: in.Name, Defines: in.Defines, Libs: in.Libs, KMDF: in.KMDF, Toolchain: in.Toolchain})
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
			if in.INF {
				opts.Package = map[string][]byte{}
				for _, n := range []string{st.Name + ".sys", st.Name + ".inf", st.Name + ".cat", "qfa-test.crt"} {
					p, ok := st.Artifacts[n]
					if !ok {
						return nil, nil, fmt.Errorf("build %s has no %s (built before driver packages existed? rebuild it)", in.BuildID, n)
					}
					b, err := os.ReadFile(p)
					if err != nil {
						return nil, nil, err
					}
					opts.Package[n] = b
				}
			}
			if st.KMDF != "" {
				opts.ParamsSubkey = "Parameters" // where WdfDriverOpenParametersRegistryKey looks
			}
			res, err := s.mgr.WinDriverLoad(ctx, in.VMID, opts)
			return nil, res, err
		})
}

type winVerifierIn struct {
	VMID             string   `json:"vm_id" jsonschema:"Windows VM id"`
	Action           string   `json:"action,omitempty" jsonschema:"query (default), set or off"`
	Drivers          []string `json:"drivers,omitempty" jsonschema:"driver file names (mydrv.sys); set: the drivers to verify; off: the ones to stop verifying (default all)"`
	Flags            string   `json:"flags,omitempty" jsonschema:"set: standard, hex flags, or comma-separated names, e.g. standard,low_resources"`
	FaultProbability int      `json:"fault_probability,omitempty" jsonschema:"low_resources: chance per allocation, in 1/10000, that it fails (default 600 = 6%)"`
	PoolTags         string   `json:"pool_tags,omitempty" jsonschema:"low_resources: only fail allocations with these pool tags (e.g. Qfa*)"`
}
