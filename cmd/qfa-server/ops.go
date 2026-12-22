package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"qfa/internal/dockerapi"
	"qfa/internal/hostinfo"
	"qfa/internal/native"
	"qfa/internal/vmm"
)

// limitsFromEnv reads the resource limits. Unset variables get defaults
// sized to the host; "0" (or "off" for durations) disables a limit.
func limitsFromEnv() (lim vmm.Limits, gcAge, gcEvery time.Duration, maxBuilds int, err error) {
	memMiB, cpus := int64(hostinfo.Mem().Total>>20), hostinfo.CPUs()
	ints := []struct {
		key string
		def int64
		dst *int64
	}{
		{"QFA_MAX_RAM_MIB", memMiB * 3 / 4, &lim.MaxRAMMiB},
		{"QFA_MIN_FREE_GIB", 20, &lim.MinFreeGiB},
	}
	for _, v := range ints {
		*v.dst = v.def
		if s := os.Getenv(v.key); s != "" {
			if *v.dst, err = strconv.ParseInt(s, 10, 64); err != nil || *v.dst < 0 {
				return lim, 0, 0, 0, fmt.Errorf("%s=%q: want a number (0: no limit)", v.key, s)
			}
		}
	}
	small := []struct {
		key string
		def int
		dst *int
	}{
		{"QFA_MAX_VMS", 16, &lim.MaxVMs},
		{"QFA_MAX_CPUS", 2 * cpus, &lim.MaxCPUs},
		{"QFA_MAX_BUILDS", 2, &maxBuilds},
	}
	for _, v := range small {
		*v.dst = v.def
		if s := os.Getenv(v.key); s != "" {
			if *v.dst, err = strconv.Atoi(s); err != nil || *v.dst < 0 {
				return lim, 0, 0, 0, fmt.Errorf("%s=%q: want a number (0: no limit)", v.key, s)
			}
		}
	}
	durs := []struct {
		key, def string
		dst      *time.Duration
	}{
		{"QFA_DEFAULT_TTL", "24h", &lim.DefaultTTL},
		{"QFA_TTL_GRACE", "24h", &lim.TTLGrace},
		{"QFA_GC_AGE", "7d", &gcAge},
		{"QFA_GC_INTERVAL", "6h", &gcEvery},
	}
	for _, v := range durs {
		s := os.Getenv(v.key)
		if s == "" {
			s = v.def
		}
		if s == "0" || s == "off" || s == "none" {
			*v.dst = 0
			continue
		}
		if *v.dst, err = vmm.ParseDuration(s); err != nil {
			return lim, 0, 0, 0, fmt.Errorf("%s: %w", v.key, err)
		}
	}
	return lim, gcAge, gcEvery, maxBuilds, nil
}

// nativeRuntime tells whether VMs run as host processes.
func nativeRuntime(mode string) (bool, error) {
	switch mode {
	case "", "auto":
		return runtime.GOOS == "darwin", nil
	case "native":
		return true, nil
	case "docker":
		return false, nil
	}
	return false, fmt.Errorf("QFA_RUNTIME=%s: want auto, docker or native", mode)
}

// openNative finds the host's QEMU and opens the native runtime under root.
func openNative(root, bin, accel string) (*native.QEMU, vmm.Runtime, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, nil, err
	}
	if err := native.CheckRoot(root); err != nil {
		return nil, nil, err
	}
	q, err := native.Detect(bin, accel)
	if err != nil {
		return nil, nil, err
	}
	// qemu-img: the one beside this QEMU.
	if err := os.Setenv("PATH", filepath.Dir(q.Bin)+string(os.PathListSeparator)+os.Getenv("PATH")); err != nil {
		return nil, nil, err
	}
	if _, err := exec.LookPath("qemu-img"); err != nil {
		return nil, nil, fmt.Errorf("qemu-img not found beside %s: %w", q.Bin, err)
	}
	rt, err := native.New(root)
	return q, rt, err
}

type check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// healthz checks what the server needs to work: Docker (through the
// proxy) and the VM image, or the host's QEMU; a writable QFA_ROOT with space above the floor.
// 503 when one fails.
func healthz(dc *dockerapi.Client, qemu *native.QEMU, root, qemuImage string, minFreeGiB int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var checks []check
		add := func(name string, err error, detail string) {
			c := check{Name: name, OK: err == nil, Detail: detail}
			if err != nil {
				c.Detail = err.Error()
			}
			checks = append(checks, c)
		}
		var err error
		if qemu != nil {
			_, err = os.Stat(qemu.Bin)
			add("qemu", err, qemu.Version+", "+qemu.Accel)
		} else {
			add("docker", dc.Ping(ctx), "")
			var ok bool
			ok, err = dc.ImageExists(ctx, qemuImage)
			if err == nil && !ok {
				err = fmt.Errorf("VM image %s is missing (make build-images)", qemuImage)
			}
			add("vm_image", err, qemuImage)
		}
		probe := filepath.Join(root, ".healthz")
		err = os.WriteFile(probe, []byte("ok"), 0o644)
		_ = os.Remove(probe)
		add("root_writable", err, root)
		var st syscall.Statfs_t
		if err := syscall.Statfs(root, &st); err != nil {
			add("disk", err, "")
		} else {
			free := st.Bavail * uint64(st.Bsize)
			var derr error
			if int64(free) < minFreeGiB<<30 {
				derr = fmt.Errorf("%.1f GiB free, below QFA_MIN_FREE_GIB=%d: VMs, snapshots and builds are refused (gc)", float64(free)/(1<<30), minFreeGiB)
			}
			add("disk", derr, fmt.Sprintf("%.1f GiB free", float64(free)/(1<<30)))
		}
		healthy := true
		for _, c := range checks {
			healthy = healthy && c.OK
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": healthy, "checks": checks})
	}
}

// healthcheck asks the local server's /healthz.
func healthcheck(addr string) int {
	host, port, ok := strings.Cut(addr, ":")
	if !ok {
		port = addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 8 * time.Second}
	resp, err := c.Get("http://" + host + ":" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	var body struct {
		Checks []check `json:"checks"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	for _, c := range body.Checks {
		if !c.OK {
			fmt.Fprintf(os.Stderr, "unhealthy: %s: %s\n", c.Name, c.Detail)
		}
	}
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
