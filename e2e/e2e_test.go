//go:build e2e

// Package e2e replays qfa's end-to-end scenarios against a running
// qfa-server (make e2e): real VMs, real builds, real crashes. Every scenario
// checks what an agent would rely on, e.g. that a dump analysis names the
// faulting source line. They take minutes each.
//
// Environment:
//
//	QFA_URL           MCP endpoint (default http://127.0.0.1:7700/mcp)
//	QFA_E2E_WS        workspace dir holding copies of examples/ (set by scripts/e2e.sh)
//	QFA_E2E_KERNEL    reuse this kernel build instead of building QFA_E2E_LINUX_SRC
//	QFA_E2E_LINUX_SRC Linux source tree inside a workspace (built with preset kasan)
//	QFA_E2E_FUZZ_KERNEL a kernel build with preset fuzz, for TestCoverage
//	(TestWebUI uses QFA_E2E_KERNEL too)
//	QFA_E2E_RR=1      also run TestReplay (record/replay under TCG: ~30 min)
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var (
	sessOnce sync.Once
	sess     *mcp.ClientSession
	sessErr  error
)

type obj = map[string]any

func session(t *testing.T) *mcp.ClientSession {
	t.Helper()
	sessOnce.Do(func() {
		url := os.Getenv("QFA_URL")
		if url == "" {
			url = "http://127.0.0.1:7700/mcp"
		}
		c := mcp.NewClient(&mcp.Implementation{Name: "qfa-e2e", Version: "0.1.0"}, nil)
		sess, sessErr = c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: url}, nil)
	})
	if sessErr != nil {
		t.Fatalf("connect to qfa-server: %v", sessErr)
	}
	return sess
}

// call runs a tool and returns its structured result; a tool error fails
// the test unless allowErr.
func callE(t *testing.T, tool string, args obj, allowErr bool) (obj, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	start := time.Now()
	res, err := session(t).CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	out := obj{}
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(b, &out)
	}
	t.Logf("%s (%.1fs)", tool, time.Since(start).Seconds())
	if res.IsError {
		var msg strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				msg.WriteString(tc.Text)
			}
		}
		if !allowErr {
			t.Fatalf("%s %v: %s", tool, args, msg.String())
		}
		return out, fmt.Errorf("%s", msg.String())
	}
	// A boot longer than the call goes on as a task, with the same result.
	switch tool {
	case "vm_create", "vm_start", "vm_reset", "vm_reboot":
		if id := str(out, "task", "id"); id != "" {
			return followTask(t, tool, id, allowErr)
		}
	}
	return out, nil
}

func followTask(t *testing.T, tool, id string, allowErr bool) (obj, error) {
	t.Helper()
	for {
		task, _ := callE(t, "task_info", obj{"task_id": id, "wait": 45}, false)
		if str(task, "ended") == "" {
			continue
		}
		if str(task, "state") != "done" {
			if !allowErr {
				t.Fatalf("%s: %s", tool, str(task, "error"))
			}
			return obj{}, fmt.Errorf("%s", str(task, "error"))
		}
		res, _ := task["result"].(map[string]any)
		return res, nil
	}
}

// fire starts a call in the background and ignores its result: for guest
// commands that hang on a breakpoint or take the guest down.
func fire(t *testing.T, tool string, args obj) {
	s := session(t)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, _ = s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	}()
}

func call(t *testing.T, tool string, args obj) obj {
	t.Helper()
	out, _ := callE(t, tool, args, false)
	return out
}

func str(v any, path ...string) string {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func ws(t *testing.T, name string) string {
	t.Helper()
	dir := os.Getenv("QFA_E2E_WS")
	if dir == "" {
		t.Skip("QFA_E2E_WS not set (run through make e2e)")
	}
	return filepath.Join(dir, name)
}

func hasImage(t *testing.T, name string) bool {
	out := call(t, "vm_list_images", obj{})
	return strings.Contains(str(out), `"name":"`+name+`"`)
}

func build(t *testing.T, tool string, args obj) string {
	t.Helper()
	args["wait_s"] = 1800
	out := call(t, tool, args)
	if str(out, "state") != "succeeded" {
		t.Fatalf("%s: %s\n%s", tool, str(out, "state"), str(out, "log_tail"))
	}
	return str(out, "build_id")
}

func createVM(t *testing.T, args obj) string {
	t.Helper()
	id := str(call(t, "vm_create", args), "vm", "id")
	t.Cleanup(func() { callE(t, "vm_destroy", obj{"vm_id": id}, true) })
	return id
}

// lastSeq is the VM's latest event, so that waitCrash only sees new ones.
func lastSeq(t *testing.T, vm string) float64 {
	t.Helper()
	n, _ := call(t, "events_wait", obj{"vm_id": vm})["last_seq"].(float64)
	return n
}

func waitCrash(t *testing.T, vm string, after float64, timeout int, types ...string) string {
	t.Helper()
	if len(types) == 0 {
		types = []string{"crash"}
	}
	out := call(t, "events_wait", obj{"vm_id": vm, "types": types, "after_seq": after, "timeout_s": timeout})
	t.Logf("events after %v: %s", after, str(out, "events"))
	s := str(out, "events")
	if s == "" || s == "null" || s == "[]" {
		t.Fatalf("no crash event within %ds", timeout)
	}
	return s
}

func shell(t *testing.T, vm, cmd string) string {
	t.Helper()
	return str(call(t, "guest_exec", obj{"vm_id": vm, "shell": cmd, "timeout_s": 60}), "stdout")
}

func winCmd(t *testing.T, vm, cmd string) (string, error) {
	t.Helper()
	out, err := callE(t, "guest_exec", obj{"vm_id": vm, "path": `C:\Windows\System32\cmd.exe`, "args": []string{"/c", cmd}, "timeout_s": 60}, true)
	return str(out, "stdout"), err
}

// waitWinAgent waits for a Windows guest agent (boot, reboot).
func waitWinAgent(t *testing.T, vm string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		if out, err := winCmd(t, vm, "echo ready"); err == nil && strings.Contains(out, "ready") {
			return
		}
		time.Sleep(5 * time.Second)
	}
	t.Fatalf("guest agent of %s did not answer within 15 minutes", vm)
}

// resetWin reboots a bugchecked Windows VM. It runs deferred, also after
// a failure, so that the next scenario starts from a running system.
func resetWin(t *testing.T, vm string) {
	t.Helper()
	callE(t, "kd_detach", obj{"vm_id": vm}, true)
	callE(t, "qmp_command", obj{"vm_id": vm, "command": "system_reset"}, true)
	callE(t, "qmp_command", obj{"vm_id": vm, "command": "cont"}, true)
	time.Sleep(20 * time.Second)
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		if out, err := winCmd(t, vm, "echo ready"); err == nil && strings.Contains(out, "ready") {
			time.Sleep(10 * time.Second) // services after the agent
			return
		}
		time.Sleep(5 * time.Second)
	}
	t.Errorf("guest agent of %s did not come back after reset", vm)
}

func must(t *testing.T, what, s string, re string) {
	t.Helper()
	if !regexp.MustCompile(re).MatchString(s) {
		t.Fatalf("%s: %q not found in:\n%s", what, re, s)
	}
}

// TestLinux: kernel and module builds, gdb with a pending breakpoint in
// module_init, an oops with panic_on_oops, dump analysis naming the source
// line, and a fork that continues from the same instant.
func TestLinux(t *testing.T) {
	if !hasImage(t, "debian12-dbg") {
		t.Skip("no debian12-dbg image")
	}
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if kernel == "" {
		src := os.Getenv("QFA_E2E_LINUX_SRC")
		if src == "" {
			t.Skip("set QFA_E2E_KERNEL or QFA_E2E_LINUX_SRC")
		}
		kernel = build(t, "build_linux_kernel", obj{"src": src, "preset": "kasan"})
	}
	mod := build(t, "build_linux_module", obj{"src": ws(t, "linux/qfa_hello"), "kernel_build": kernel})
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-linux", "wait_for_serial": ":~# $"})
	call(t, "guest_file_push", obj{"vm_id": vm, "build_id": mod, "file": "qfa_hello.ko", "dest": "/root/qfa_hello.ko"})
	shell(t, vm, "echo before-fork > /root/marker; sync")

	t.Run("fork", func(t *testing.T) {
		out := call(t, "vm_fork", obj{"vm_id": vm, "count": 1})
		var clones []string
		_ = json.Unmarshal([]byte(str(out, "clones")), &clones)
		if len(clones) != 1 {
			t.Fatalf("clones: %v", out)
		}
		t.Cleanup(func() { callE(t, "vm_destroy", obj{"vm_id": clones[0]}, true) })
		must(t, "clone marker", shell(t, clones[0], "cat /root/marker"), "before-fork")
		shell(t, clones[0], "echo clone > /root/marker")
		must(t, "source unaffected", shell(t, vm, "cat /root/marker"), "before-fork")
	})

	call(t, "snapshot_create", obj{"vm_id": vm, "name": "clean"})

	t.Run("gdb", func(t *testing.T) {
		call(t, "dbg_attach", obj{"vm_id": vm, "module_builds": []string{mod}})
		defer callE(t, "dbg_detach", obj{"vm_id": vm}, true)
		call(t, "dbg_break", obj{"vm_id": vm, "location": "qfa_hello_init"})
		call(t, "dbg_continue", obj{"vm_id": vm, "wait_s": 1})
		fire(t, "guest_exec", obj{"vm_id": vm, "shell": "insmod /root/qfa_hello.ko boom=1", "timeout_s": 120})
		out := call(t, "dbg_continue", obj{"vm_id": vm, "wait_s": 60})
		must(t, "breakpoint", str(out, "stop", "reason"), "breakpoint-hit")
		must(t, "boom", str(call(t, "dbg_command", obj{"vm_id": vm, "command": "print boom"}), "output"), `= 1`)
		call(t, "dbg_break", obj{"vm_id": vm, "location": "oops_begin"})
		call(t, "dbg_continue", obj{"vm_id": vm, "wait_s": 60})
		bt := str(call(t, "dbg_backtrace", obj{"vm_id": vm}))
		must(t, "unwound to the faulting line", bt, `qfa_hello_init[^}]*"line":"15"`)
	})

	call(t, "snapshot_restore", obj{"vm_id": vm, "name": "clean"})

	t.Run("repro", func(t *testing.T) {
		// Half the runs load the module with boom=1, by the clock: an
		// intermittent crash. (Not /dev/urandom: every run restores the
		// same RNG state.)
		out := call(t, "repro_run", obj{"vm_id": vm, "runs": 12, "parallel": 3, "timeout_s": 30, "module_builds": []string{mod},
			"shell": "if [ $(( $(date +%N) / 1000 % 2 )) = 1 ]; then insmod /root/qfa_hello.ko boom=1; fi; true"})
		t.Logf("repro_run: outcomes %s, %ss", str(out, "outcomes"), str(out, "seconds"))
		var o struct{ Crash, Ok int }
		_ = json.Unmarshal([]byte(str(out, "outcomes")), &o)
		if o.Crash+o.Ok != 12 || o.Crash == 0 || o.Ok == 0 {
			t.Errorf("expected 12 runs, some crashing and some not: %s", str(out, "results"))
		}
		var sigs []struct {
			Signature string
			Count     int
		}
		_ = json.Unmarshal([]byte(str(out, "signatures")), &sigs)
		if len(sigs) != 1 || sigs[0].Count != o.Crash || !strings.HasSuffix(sigs[0].Signature, " in qfa_hello_init [qfa_hello]") {
			t.Errorf("expected one crash signature in qfa_hello_init for all crashes: %+v", sigs)
		}
		must(t, "source unaffected", shell(t, vm, "lsmod | grep -c qfa_hello || true"), `^0`)
	})

	t.Run("dump", func(t *testing.T) {
		seq := lastSeq(t, vm)
		fire(t, "guest_exec", obj{"vm_id": vm, "shell": "echo 1 > /proc/sys/kernel/panic_on_oops; insmod /root/qfa_hello.ko boom=1", "timeout_s": 30})
		must(t, "crash event", waitCrash(t, vm, seq, 120, "kernel_panic"), "kernel_panic")
		rep := call(t, "crash_report", obj{"vm_id": vm, "module_builds": []string{mod}})
		must(t, "crash title", str(rep, "signature"), `^(BUG: kernel NULL pointer dereference|general protection fault) in qfa_hello_init \[qfa_hello\]$`)
		must(t, "culprit line", str(rep, "culprit", "location"), `qfa_hello\.c:15$`)
		must(t, "culprit source", str(rep, "source"), `=>\s+15 `)
		must(t, "stack resolved", str(rep, "stack"), `"function":"do_one_initcall"[^}]*"location":"[^"]*init/main\.c:\d+"`)
		must(t, "seen by this VM", str(rep, "seen", "vms"), `"`+vm+`"`)
		out := call(t, "linux_dump", obj{"vm_id": vm, "module_builds": []string{mod}, "new": true})
		must(t, "fault rip", str(out, "fault", "rip"), `^qfa_hello_init\+`)
		must(t, "fault line", str(out, "fault", "line"), `Line 15 of .*qfa_hello\.c`)
		must(t, "bt of the faulting task", str(out, "outputs"), `COMMAND: \\"insmod\\"[\s\S]*do_init_module`)
		out = call(t, "linux_dump", obj{"vm_id": vm, "module_builds": []string{mod}, "drgn": "print(prog['boom'].value_())"})
		if str(out, "taken") != "false" {
			t.Errorf("the second call should reuse the dump")
		}
		must(t, "drgn", str(out, "drgn_output"), `^1\s*$`)
		out = call(t, "mem_analyze", obj{"vm_id": vm, "plugins": []string{"linux.lsmod"}})
		must(t, "volatility lsmod", str(out, "outputs"), `qfa_hello`)
	})
}

// TestWindows: a WDM driver crash analyzed from a dump, Driver Verifier
// catching a pool overrun, and a PnP KMDF driver crashing in its power-up
// callback.
func TestWindows(t *testing.T) {
	if !hasImage(t, "windows-11-dbg") {
		t.Skip("no windows-11-dbg image")
	}
	wdm := build(t, "build_windows_driver", obj{"src": ws(t, "windows/qfa_hello_win")})
	kmdf := build(t, "build_windows_driver", obj{"src": ws(t, "windows/qfa_kmdf_pnp"), "kmdf": "1.33"})
	target := createVM(t, obj{"image": "windows-11-dbg", "name": "e2e-target", "ram": "4G", "cpus": 4})
	dbg := createVM(t, obj{"image": "windows-11-dbg", "name": "e2e-dbg", "ram": "4G", "cpus": 4})
	waitWinAgent(t, target)
	waitWinAgent(t, dbg)

	dump := func(t *testing.T) obj {
		t.Helper()
		out := call(t, "kd_dump", obj{"vm_id": target, "debugger_vm_id": dbg, "command": "!analyze -v"})
		if str(out, "state") != "broken" {
			t.Fatalf("kd did not open the dump: %v", out)
		}
		return out
	}

	t.Run("wdm_crash", func(t *testing.T) {
		seq := lastSeq(t, target)
		callE(t, "win_driver_load", obj{"vm_id": target, "build_id": wdm, "params": obj{"Boom": 1}}, true)
		defer resetWin(t, target)
		waitCrash(t, target, seq, 120)
		out := dump(t)
		must(t, "bucket", str(out, "command_output"), `Failure\.Bucket\s*\n\s*Value: \S*qfa_hello_win!DriverEntry`)
		rep := call(t, "crash_report", obj{"vm_id": target})
		must(t, "crash_report signature", str(rep, "signature"), `qfa_hello_win!DriverEntry`)
		must(t, "crash_report bugcheck", str(rep, "bugcheck", "code"), `^0x[0-9A-F]+$`)
		must(t, "crash_report stack", str(rep, "report"), `qfa_hello_win!DriverEntry`)
		vol := call(t, "mem_analyze", obj{"vm_id": target, "plugins": []string{"windows.modules"}})
		must(t, "volatility modules", str(vol, "outputs"), `(?i)qfa_hello_win\.sys`)
	})

	t.Run("verifier_tool", func(t *testing.T) {
		// The driver is installed by the wdm_crash scenario.
		out := call(t, "win_verifier", obj{"vm_id": target, "action": "set", "drivers": []string{"qfa_hello_win.sys"}, "flags": "standard,low_resources"})
		must(t, "rebooted", str(out, "rebooted"), "true")
		must(t, "flags", str(out, "flag_names"), `"low_resources"`)
		must(t, "standard flags", str(out, "flag_names"), `"special_pool"`)
		must(t, "driver", str(out, "drivers"), `"qfa_hello_win.sys"`)
		// Loaded under Verifier (no Boom: a clean load), it shows in the
		// per-driver counters.
		call(t, "win_driver_load", obj{"vm_id": target, "build_id": wdm})
		out = call(t, "win_verifier", obj{"vm_id": target})
		must(t, "counters", str(out, "stats"), `"PoolAllocationsAttempted"`)
		must(t, "per driver", str(out, "per_driver"), `"loads":[1-9][\s\S]*"name":"qfa_hello_win.sys"`)
		out = call(t, "win_verifier", obj{"vm_id": target, "action": "off"})
		must(t, "off", str(out, "drivers"), `^\[\]$`)
	})

	t.Run("verifier", func(t *testing.T) {
		seq := lastSeq(t, target)
		callE(t, "win_driver_load", obj{"vm_id": target, "build_id": wdm, "params": obj{"Boom": 2}, "verifier": "standard"}, true)
		defer func() {
			resetWin(t, target)
			out, _ := callE(t, "win_driver_load", obj{"vm_id": target, "build_id": wdm, "verifier": "off", "no_start": true}, true)
			if !strings.Contains(str(out, "verifier"), "turned off") {
				t.Errorf("turning Verifier off: %v", out)
			}
		}()
		waitCrash(t, target, seq, 120)
		out := dump(t)
		must(t, "bugcheck", str(out, "command_output"), `BUGCHECK_CODE:\s*c1`)
		must(t, "stack", str(out, "bugcheck_stack"), `DifExFreePoolWithTagWrapper[\s\S]*qfa_hello_win!DriverEntry`)
	})

	t.Run("kmdf_inf", func(t *testing.T) {
		out := call(t, "win_driver_load", obj{"vm_id": target, "build_id": kmdf, "inf": true, "params": obj{"Boom": 0}})
		if str(out, "started") != "true" {
			t.Fatalf("INF install: %v", out)
		}
		path, _ := winCmd(t, target, "sc qc qfa_kmdf_pnp")
		must(t, "runs from the driver store", path, `DriverStore\\FileRepository\\qfa_kmdf_pnp\.inf_`)
	})

	t.Run("kmdf_pnp", func(t *testing.T) {
		seq := lastSeq(t, target)
		callE(t, "win_driver_load", obj{"vm_id": target, "build_id": kmdf, "pnp": true, "params": obj{"Boom": 2}}, true)
		defer resetWin(t, target)
		waitCrash(t, target, seq, 120)
		out := dump(t)
		must(t, "bucket", str(out, "command_output"), `Failure\.Bucket\s*\n\s*Value: \S*qfa_kmdf_pnp!qfaEvtD0Entry`)
	})
}

// TestCoverage: KCOV coverage of a module's init, resolved to its source
// lines (needs a kernel built with preset fuzz).
func TestCoverage(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_FUZZ_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_FUZZ_KERNEL (a build with preset fuzz)")
	}
	mod := build(t, "build_linux_module", obj{"src": ws(t, "linux/qfa_hello"), "kernel_build": kernel})
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-cov", "wait_for_serial": ":~# $"})
	call(t, "guest_file_push", obj{"vm_id": vm, "build_id": mod, "file": "qfa_hello.ko", "dest": "/root/qfa_hello.ko"})
	out := call(t, "cov_run", obj{"vm_id": vm, "command": []string{"/usr/sbin/insmod", "/root/qfa_hello.ko", "boom=1"}, "module_builds": []string{mod}})
	must(t, "module function", str(out, "functions"), `qfa_hello_init`)
	must(t, "branch taken", str(out, "files"), `"lines":"[^"]*\b14\b`)
}

// TestReplay: records a module's crash, replays it under gdb to the fault,
// then runs backwards one instruction and back to the module's init.
func TestReplay(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if os.Getenv("QFA_E2E_RR") != "1" || kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_RR=1 and QFA_E2E_KERNEL")
	}
	mod := build(t, "build_linux_module", obj{"src": ws(t, "linux/qfa_hello"), "kernel_build": kernel})
	rec := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-rr", "record": true,
		"wait_for_serial": ":~# $", "wait_timeout_s": 1200})
	for i := 0; ; i++ {
		if _, err := callE(t, "guest_exec", obj{"vm_id": rec, "shell": "true", "timeout_s": 30}, true); err == nil {
			break
		} else if i == 30 {
			t.Fatalf("guest agent: %v", err)
		}
		time.Sleep(10 * time.Second)
	}
	call(t, "guest_file_push", obj{"vm_id": rec, "build_id": mod, "file": "qfa_hello.ko", "dest": "/root/qfa_hello.ko"})
	call(t, "guest_exec", obj{"vm_id": rec, "path": "/usr/sbin/insmod", "args": []string{"/root/qfa_hello.ko", "boom=1"}, "timeout_s": 60})
	call(t, "events_wait", obj{"vm_id": rec, "types": []string{"oops"}, "timeout_s": 300})
	time.Sleep(15 * time.Second) // let the oops reach the log

	rp := str(call(t, "vm_replay", obj{"vm_id": rec}), "replay_vm")
	t.Cleanup(func() { callE(t, "vm_destroy", obj{"vm_id": rp}, true) })
	call(t, "dbg_attach", obj{"vm_id": rp, "module_builds": []string{mod}})
	call(t, "dbg_break", obj{"vm_id": rp, "location": "exc_general_protection"})
	out := call(t, "dbg_continue", obj{"vm_id": rp, "wait_s": 3600})
	must(t, "replayed fault", str(out, "stop", "frame", "func"), `^exc_general_protection$`)
	out = call(t, "dbg_command", obj{"vm_id": rp, "command": "reverse-stepi", "wait_s": 3600})
	must(t, "reverse-stepi", str(out, "stop", "frame", "func"), `^asm_exc_general_protection$`)
	call(t, "dbg_break", obj{"vm_id": rp, "location": "qfa_hello_init"})
	out = call(t, "dbg_command", obj{"vm_id": rp, "command": "reverse-continue", "wait_s": 3600})
	must(t, "reverse-continue", str(out, "stop", "frame", "func"), `^qfa_hello_init$`)
	out = call(t, "dbg_command", obj{"vm_id": rp, "command": "p boom"})
	must(t, "boom", str(out, "output"), `= 1`)
}

// TestWebUI: the overview lists a new VM with a live display, the VNC
// WebSocket upgrades, the console streams, and the activity feed has the
// tool calls.
func TestWebUI(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_KERNEL")
	}
	base := strings.TrimSuffix(os.Getenv("QFA_URL"), "/mcp")
	if base == "" {
		base = "http://127.0.0.1:7700"
	}
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-ui", "wait_for_serial": ":~# $"})
	shell(t, vm, "echo webui-marker")

	get := func(path string, hdr map[string]string, limit int64) (*http.Response, string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if limit == 0 { // an upgraded connection: its body is the connection
			return resp, ""
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
		return resp, string(b)
	}

	_, body := get("/ui/api/overview", nil, 1<<20)
	must(t, "overview lists the VM with a display", body, `"id":"`+vm+`"[^}]*"display":true`)

	resp, _ := get("/ui/vnc/"+vm, map[string]string{"Upgrade": "websocket", "Connection": "Upgrade",
		"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Protocol": "binary"}, 0)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("VNC WebSocket: status %d", resp.StatusCode)
	}

	_, body = get("/ui/api/vms/"+vm+"/serial", nil, 64<<10)
	must(t, "serial stream", body, `event: output`)
	_, body = get("/ui/api/activity", nil, 256<<10)
	must(t, "activity feed", body, `"tool":"vm_create"`)

	// Stop and start from the UI: the VM boots again from its disk, and qfa
	// is attached to it again (console and QMP).
	action := func(name string, wait time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/ui/api/vms/"+vm+"/action", strings.NewReader(`{"action":"`+name+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", name, resp.StatusCode, b)
		}
	}
	action("stop", 90*time.Second)
	_, body = get("/ui/api/overview", nil, 1<<20)
	must(t, "stopped VM", body, `"id":"`+vm+`"[^}]*"container_state":"exited"`)
	action("start", 6*time.Minute)
	_, body = get("/ui/api/overview", nil, 1<<20)
	must(t, "started VM", body, `"id":"`+vm+`"[^}]*"container_state":"running","qemu_state":"running"`)
	deadline := time.Now().Add(5 * time.Minute)
	for {
		out, err := callE(t, "guest_exec", obj{"vm_id": vm, "shell": "echo after-restart", "timeout_s": 20}, true)
		if err == nil && strings.Contains(str(out, "stdout"), "after-restart") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the guest agent did not answer within 5 minutes of the restart: %v", err)
		}
		time.Sleep(5 * time.Second)
	}

	req, _ := http.NewRequest(http.MethodGet, base+"/ui/api/overview", nil)
	req.Host = "evil.example"
	if r, err := http.DefaultClient.Do(req); err != nil || r.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Host header should be refused: %v %v", err, r)
	} else {
		r.Body.Close()
	}
}

// TestLifecycle reboots, resets, stops and starts a VM through the MCP
// tools; after each the guest must be back with a fresh uptime.
func TestLifecycle(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_KERNEL")
	}
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-lifecycle", "wait_for_serial": ":~# $"})
	uptime := func() float64 {
		t.Helper()
		var up float64
		fmt.Sscan(shell(t, vm, "cut -d' ' -f1 /proc/uptime"), &up)
		return up
	}
	waitUp := obj{"vm_id": vm, "wait_for_agent": true, "wait_timeout_s": 300}
	booted := func(what string, out obj) {
		t.Helper()
		if b, _ := out["wait_timed_out"].(bool); b {
			t.Fatalf("%s: guest agent not back: %v", what, out)
		}
		if up := uptime(); up > 120 {
			t.Fatalf("%s: uptime %.0fs, the guest did not boot again", what, up)
		}
	}
	time.Sleep(5 * time.Second)
	shell(t, vm, "sync")

	out := call(t, "vm_reboot", obj{"vm_id": vm, "wait_for_serial": ":~# $", "wait_for_agent": true, "wait_timeout_s": 300})
	must(t, "vm_reboot event", str(out, "event"), `"type":"reset"`)
	booted("vm_reboot", out)

	booted("vm_reset", call(t, "vm_reset", waitUp))

	call(t, "vm_stop", obj{"vm_id": vm, "force": true})
	must(t, "status after vm_stop", str(call(t, "vm_status", obj{"vm_id": vm})), `"container_state":"exited"`)
	booted("vm_start after force stop", call(t, "vm_start", waitUp))

	call(t, "vm_stop", obj{"vm_id": vm})
	if _, err := callE(t, "vm_reset", obj{"vm_id": vm}, true); err == nil {
		t.Errorf("vm_reset of a stopped VM should fail")
	}
	booted("vm_start after stop", call(t, "vm_start", waitUp))
}

// TestBisect bisects the synthetic history of scripts/make-bisect-repo.sh:
// the third of four commits makes the kernel print "qfa-bisect-bug".
func TestBisect(t *testing.T) {
	src := os.Getenv("QFA_E2E_BISECT_SRC")
	if src == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_BISECT_SRC (scripts/make-bisect-repo.sh)")
	}
	out := call(t, "kernel_bisect", obj{"src": src, "good": []string{"HEAD~3"}, "bad": "HEAD",
		"test": "! dmesg | grep -q qfa-bisect-bug", "wait_s": 1800})
	for str(out, "state") == "running" {
		out = call(t, "bisect_status", obj{"bisect_id": str(out, "bisect_id"), "wait_s": 1800})
	}
	t.Logf("bisection: %s; steps: %s", str(out, "message"), str(out, "steps"))
	if str(out, "state") != "found" {
		t.Fatalf("bisection did not find the commit: %v", out)
	}
	must(t, "first bad commit", str(out, "first_bad_commit", "subject"), `^introduce the bug$`)
}

// TestQemuBuild builds qfa's QEMU (bundled source plus qfa's patches) and
// boots a VM on it.
func TestQemuBuild(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_KERNEL")
	}
	q := build(t, "build_qemu", obj{})
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-qemu", "qemu_build": q, "wait_for_serial": ":~# $"})
	must(t, "VM metadata", str(call(t, "vm_status", obj{"vm_id": vm})), `"qemu_build":"`+q+`"`)
	props := str(call(t, "qmp_command", obj{"vm_id": vm, "command": "device-list-properties", "arguments": obj{"typename": "intel-iommu"}}))
	must(t, "qfa's patch is in", props, `"name":"dma-opt-in"`)
	must(t, "guest runs", shell(t, vm, "echo on-qfa-qemu"), "on-qfa-qemu")
}

// TestFaults traces the example module and drives its error path with
// fault injection: failing its second allocation frees a buffer twice,
// which KASAN reports. Needs a kernel built with preset faults
// (QFA_E2E_FAULTS_KERNEL).
func TestFaults(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_FAULTS_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_FAULTS_KERNEL (a build_linux_kernel preset faults build)")
	}
	mod := build(t, "build_linux_module", obj{"src": ws(t, "linux/qfa_hello"), "kernel_build": kernel})
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-faults", "wait_for_serial": ":~# $"})
	call(t, "guest_file_push", obj{"vm_id": vm, "build_id": mod, "file": "qfa_hello.ko", "dest": "/root/qfa_hello.ko"})
	shell(t, vm, "insmod /root/qfa_hello.ko")
	const trigger = "echo 1 > /sys/module/qfa_hello/parameters/alloc_test"

	t.Run("trace", func(t *testing.T) {
		out := call(t, "trace_run", obj{"vm_id": vm, "shell": trigger, "module": "qfa_hello"})
		must(t, "graph of the module's functions", str(out, "summary"), `"name":"qfa_alloc_test"`)
		out = call(t, "trace_run", obj{"vm_id": vm, "shell": trigger, "events": []string{"kmem:kmalloc"},
			"probes": []string{"p:alloc_test qfa_alloc_test"}})
		must(t, "tracepoint", str(out, "summary"), `"name":"kmalloc"`)
		must(t, "kprobe", str(out, "summary"), `"count":1,"name":"alloc_test"`)
	})

	t.Run("scoped", func(t *testing.T) {
		// Fail the module's first allocation: the clean error path.
		out := call(t, "fault_inject", obj{"vm_id": vm, "kind": "slab", "module": "qfa_hello", "times": 1, "shell": trigger})
		must(t, "injected once", str(out, "injected"), `^1$`)
		must(t, "the write failed", str(out, "exec", "stderr"), `(?i)cannot allocate memory|I/O error`)
		if c := str(out, "crashes"); c != "" && c != "null" {
			t.Errorf("no crash expected on the clean path: %s", c)
		}
	})

	t.Run("sweep", func(t *testing.T) {
		seq := lastSeq(t, vm)
		out := call(t, "fault_inject", obj{"vm_id": vm, "kind": "slab", "sweep": 50, "shell": trigger})
		t.Logf("sweep: %s; %s", str(out, "message"), str(out, "sweep"))
		must(t, "the sweep found the bug", str(out, "message"), `made the kernel report a bug`)
		waitCrash(t, vm, seq, 30, "kasan")
		rep := call(t, "crash_report", obj{"vm_id": vm, "module_builds": []string{mod}})
		must(t, "double free in the error path", str(rep, "signature"), `^KASAN: double-free in qfa_alloc_test \[qfa_hello\]$`)
		must(t, "culprit line", str(rep, "culprit", "location"), `qfa_hello\.c:55$`)
	})
}

// TestDebugTools covers device hot-plug, packet capture, memory diffs and
// the session timeline on one VM (with network). QFA_E2E_KERNEL boots
// qfa's kernel (for mem_diff's symbols); its devices need the kernel's
// pciehp, so hot-plug runs on a second VM with the image's own kernel.
func TestDebugTools(t *testing.T) {
	kernel := os.Getenv("QFA_E2E_KERNEL")
	if kernel == "" || !hasImage(t, "debian12-dbg") {
		t.Skip("set QFA_E2E_KERNEL")
	}
	vm := createVM(t, obj{"image": "debian12-dbg", "kernel": kernel, "name": "e2e-tools", "network": "nat", "wait_for_serial": ":~# $"})

	t.Run("net_capture", func(t *testing.T) {
		out := call(t, "net_capture", obj{"vm_id": vm, "shell": "ping -c 2 -W 2 $(ip route | awk '/^default/{print $3}')", "list": 20})
		must(t, "pcap", str(out, "pcap_file"), `capture-.*\.pcap$`)
		must(t, "echo requests", str(out, "summary", "packets_list"), `icmp 98 \S+ \\u003e \S+ echo request`)
		must(t, "echo replies", str(out, "summary", "packets_list"), `echo reply`)
		out = call(t, "net_capture", obj{"vm_id": vm, "action": "start"})
		must(t, "started", str(out, "state"), "^capturing$")
		shell(t, vm, "getent hosts qfa.invalid || true")
		out = call(t, "net_capture", obj{"vm_id": vm, "action": "stop"})
		must(t, "dns", str(out, "summary", "protocols"), `"dns":`)
	})

	t.Run("mem_diff", func(t *testing.T) {
		out := call(t, "mem_diff", obj{"vm_id": vm, "regions": []obj{{"addr": "jiffies", "len": 8}, {"addr": "init_task", "len": 64}}, "shell": "sleep 1"})
		must(t, "jiffies changed", str(out, "regions"), `"label":"jiffies","len":8,"qwords":\[\{`)
		must(t, "init_task's head did not", str(out, "regions"), `"changed_bytes":0,"label":"init_task"`)
		call(t, "snapshot_create", obj{"vm_id": vm, "name": "md"})
		out = call(t, "mem_diff", obj{"vm_id": vm, "regions": []obj{{"addr": "jiffies", "len": 8}}, "from": "md"})
		must(t, "snapshot to now", str(out, "regions"), `"changed_bytes":[1-8]`)
		must(t, "back", str(out, "notes"), `back in the state`)
		must(t, "temporary snapshot gone", str(call(t, "snapshot_list", obj{"vm_id": vm}), "snapshots"), `^\[\{[^]]*"name":"md"[^]]*\}\]$`)
	})

	t.Run("experiment_run", func(t *testing.T) {
		out := call(t, "experiment_run", obj{"vm_id": vm, "wait": 600, "files": []string{"/root/exp.log"},
			"steps": []obj{{"shell": "echo made > /root/exp.log"}, {"shell": "sync; echo c > /proc/sysrq-trigger"}}})
		must(t, "the crash", str(out, "result", "outcome"), `^crash$`)
		must(t, "its steps", str(out, "result", "steps"), `"outcome":"ok"[\s\S]*"outcome":"crash"`)
		must(t, "its report", str(out, "result", "crash", "signature"), `(?i)sysrq`)
		must(t, "its archive", str(out, "result", "artifacts"), `"kind":"crash"`)
		if _, err := callE(t, "vm_status", obj{"vm_id": str(out, "result", "fork_vm_id")}, true); err == nil {
			t.Error("the fork is still there")
		}
		must(t, "the VM is untouched", shell(t, vm, "ls /root/exp.log 2>&1 || true"), `(?i)no such file`)
	})

	t.Run("devices", func(t *testing.T) {
		dvm := createVM(t, obj{"image": "debian12-dbg", "name": "e2e-devices", "wait_for_serial": "login: $"})
		call(t, "device_add", obj{"vm_id": dvm, "driver": "edu", "name": "edu"})
		out := call(t, "device_add", obj{"vm_id": dvm, "driver": "nvme", "name": "disk", "props": obj{"serial": "qfa-e2e"}, "disk_mib": 32})
		disk := str(out, "disk")
		must(t, "devices", str(call(t, "device_list", obj{"vm_id": dvm}), "devices"), `qfa_dev_disk[\s\S]*qfa_dev_edu`)
		var seen string
		for i := 0; i < 20; i++ {
			if seen = shell(t, dvm, "lspci -n; lsblk -dn -o SIZE,SERIAL"); regexp.MustCompile(`1234:11e8[\s\S]*32M qfa-e2e`).MatchString(seen) {
				break
			}
			time.Sleep(time.Second)
		}
		must(t, "the guest sees them", seen, `1234:11e8[\s\S]*32M qfa-e2e`)
		must(t, "unplugged", str(call(t, "device_del", obj{"vm_id": dvm, "name": "disk"}), "message"), `removed, its disk deleted`)
		call(t, "device_del", obj{"vm_id": dvm, "name": "edu"})
		must(t, "none left", str(call(t, "device_list", obj{"vm_id": dvm}), "devices"), `^\[\]$`)
		if _, err := os.Stat(disk); err == nil {
			t.Errorf("disk %s left behind", disk)
		}
		out = call(t, "session_timeline", obj{"vm_id": dvm})
		md := str(out, "markdown")
		must(t, "timeline", md, "`device_add`[\\s\\S]*`device_added`[\\s\\S]*`device_del`[\\s\\S]*`device_deleted`")
		must(t, "the vm_create that made it", md, "`vm_create`")
	})

	t.Run("timeline_html", func(t *testing.T) {
		out := call(t, "session_timeline", obj{"vm_id": vm, "format": "html"})
		must(t, "file", str(out, "file"), `timeline\.html$`)
		if n, _ := strconv.Atoi(str(out, "calls")); n < 5 {
			t.Errorf("calls %d", n)
		}
	})
}

// TestOps covers the guard rails: resource limits, VM lifetimes, the
// isolated network, cleanup and the health check. ~6 minutes (a VM is left
// to expire).
func TestOps(t *testing.T) {
	if !hasImage(t, "debian12-dbg") {
		t.Skip("needs the debian12-dbg image")
	}
	sys := call(t, "system_status", obj{})
	must(t, "limits", fmt.Sprint(sys["max_ram_mib"], " ", sys["min_free_gib"]), `^\d+ \d+$`)

	t.Run("quota", func(t *testing.T) {
		_, err := callE(t, "vm_create", obj{"image": "debian12-dbg", "ram": "100000G"}, true)
		if err == nil {
			t.Fatal("a 100000G VM was created")
		}
		must(t, "quota error", err.Error(), `quota exceeded: .*QFA_MAX_RAM_MIB`)
	})

	t.Run("healthz", func(t *testing.T) {
		base := strings.TrimSuffix(os.Getenv("QFA_URL"), "/mcp")
		if base == "" {
			base = "http://127.0.0.1:7700"
		}
		resp, err := http.Get(base + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("healthz %d: %s", resp.StatusCode, b)
		}
		must(t, "checks", string(b), `^\{"checks":\[\{"name":"docker","ok":true\}.*\],"ok":true\}`)
	})

	t.Run("gc_dry_run", func(t *testing.T) {
		out := call(t, "gc", obj{"older_than": "3650d"})
		must(t, "dry run", fmt.Sprint(out["dry_run"], " ", str(out, "removed")), `^true \[\]$`)
	})

	t.Run("isolated_and_ttl", func(t *testing.T) {
		vm := createVM(t, obj{"image": "debian12-dbg", "name": "e2e-isolated", "network": "isolated", "ttl": "4m", "wait_for_serial": "login: $"})
		st := call(t, "vm_status", obj{"vm_id": vm})
		must(t, "expiry", str(st, "expires_at"), `^20\d\d-`)
		// /dev/tcp connects; refused destinations answer "No route to host".
		probe := `r() { timeout 8 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1 | sed 's/.*: //' | tail -1; echo "rc=${PIPESTATUS[0]}"; }
echo "dns=$(getent hosts deb.debian.org | awk '{print $1; exit}')"
echo "internet=$(r 1.1.1.1 443 | tr '\n' ' ')"
echo "dockerhost=$(r 172.17.0.1 7700 | tr '\n' ' ')"
echo "lan=$(r 192.168.0.1 80 | tr '\n' ' ')"`
		var out string
		for i := 0; i < 30; i++ { // the guest agent comes up after the login prompt
			res, err := callE(t, "guest_exec", obj{"vm_id": vm, "path": "/bin/bash", "args": []string{"-c", probe}, "timeout_s": 60}, true)
			if err == nil {
				out = str(res, "stdout")
				break
			}
			time.Sleep(2 * time.Second)
		}
		t.Logf("probe:\n%s", out)
		must(t, "DNS resolves", out, `dns=\S+`)
		must(t, "internet reachable", out, `internet=rc=0`)
		must(t, "host blocked", out, `dockerhost=No route to host rc=1`)
		must(t, "LAN blocked", out, `lan=No route to host rc=1`)

		after := lastSeq(t, vm)
		ev := call(t, "events_wait", obj{"vm_id": vm, "types": []string{"expired"}, "after_seq": after, "timeout_s": 330})
		must(t, "expired event", str(ev, "events"), `destroyed at .*"type":"expired"`)
		must(t, "stopped", str(call(t, "vm_status", obj{"vm_id": vm})), `"container_state":"exited"`)
		if _, err := callE(t, "vm_start", obj{"vm_id": vm}, true); err == nil || !strings.Contains(err.Error(), "vm_ttl") {
			t.Errorf("vm_start of an expired VM: %v", err)
		}
		must(t, "pinned", str(call(t, "vm_ttl", obj{"vm_id": vm, "pinned": true})), `"pinned":true`)
		call(t, "vm_start", obj{"vm_id": vm})
		must(t, "timeline", str(call(t, "session_timeline", obj{"vm_id": vm}), "markdown"), "`expired`[\\s\\S]*`vm_ttl`[\\s\\S]*`lease`")
	})
}

// TestProfiles: the guide resource and playbook prompts, a Linux profile
// built in one call, and the Secure Kernel profile up to a gdb hardware
// breakpoint hit in VTL1.
func TestProfiles(t *testing.T) {
	ctx := context.Background()
	t.Run("guide_and_prompts", func(t *testing.T) {
		r, err := session(t).ReadResource(ctx, &mcp.ReadResourceParams{URI: "qfa://guide"})
		if err != nil || len(r.Contents) == 0 {
			t.Fatalf("read qfa://guide: %v", err)
		}
		must(t, "guide", r.Contents[0].Text, `(?s)## Conventions.*### securekernel`)
		p, err := session(t).GetPrompt(ctx, &mcp.GetPromptParams{Name: "linux-module", Arguments: map[string]string{"task": "e2e"}})
		if err != nil || len(p.Messages) == 0 {
			t.Fatalf("get prompt: %v", err)
		}
		must(t, "playbook", p.Messages[0].Content.(*mcp.TextContent).Text, `(?s)^Task: e2e.*vm_create profile=linux-module`)
		_, err = callE(t, "kernel_bisect", obj{"profile": "linux-module", "src": "/x", "good": []string{"a"}, "bad": "b", "test": "true"}, true)
		if err == nil || !strings.Contains(err.Error(), "VM profile") {
			t.Fatalf("kernel_bisect with a VM profile: %v", err)
		}
	})

	t.Run("linux_module", func(t *testing.T) {
		if !hasImage(t, "debian12-dbg") {
			t.Skip("needs the debian12-dbg image")
		}
		out, err := callE(t, "vm_create", obj{"profile": "linux-module", "name": "e2e-profile", "ttl": "1h"}, true)
		if err != nil {
			if strings.Contains(err.Error(), "no successful kernel build") {
				t.Skip("no kasan kernel build yet")
			}
			t.Fatal(err)
		}
		vm := str(out, "vm", "id")
		t.Cleanup(func() { callE(t, "vm_destroy", obj{"vm_id": vm}, true) })
		must(t, "profile", fmt.Sprint(str(out, "vm", "profile"), " ", str(out, "profile", "snapshot"), " ", str(out, "vm", "network")), `^linux-module clean none$`)
		must(t, "kernel", str(out, "vm", "kernel_build"), `^[0-9a-f]{8}$`)
		must(t, "snapshots", str(call(t, "snapshot_list", obj{"vm_id": vm})), `"clean"`)
		must(t, "shell", shell(t, vm, "uname -r"), `\d+\.\d+`)
	})

	t.Run("securekernel", func(t *testing.T) {
		if !hasImage(t, "windows-11-dbg") {
			t.Skip("needs the windows-11-dbg image")
		}
		out := call(t, "vm_create", obj{"profile": "securekernel", "name": "e2e-sk", "ttl": "2h"})
		vm, dbg := str(out, "vm", "id"), str(out, "profile", "debugger_vm_id")
		t.Cleanup(func() {
			callE(t, "dbg_detach", obj{"vm_id": vm}, true)
			callE(t, "kd_detach", obj{"vm_id": vm}, true)
			callE(t, "vm_destroy", obj{"vm_id": vm}, true)
			callE(t, "vm_destroy", obj{"vm_id": dbg}, true)
		})
		must(t, "vbs", str(out, "profile", "vbs", "vbs"), `^running$`)
		addr := str(out, "profile", "secure_kernel", "symbols", "IumInvokeSecureService")
		must(t, "symbol", addr, `^0xfffff[0-9a-f]{11}$`)
		call(t, "dbg_attach", obj{"vm_id": vm})
		call(t, "dbg_break", obj{"vm_id": vm, "location": "*" + addr, "hardware": true})
		st := call(t, "dbg_continue", obj{"vm_id": vm, "wait_s": 300})
		must(t, "hit", fmt.Sprint(str(st, "stop", "reason"), " ", str(st, "stop", "frame", "addr")), `^breakpoint-hit `+addr+`$`)
		call(t, "dbg_detach", obj{"vm_id": vm})
	})
}
