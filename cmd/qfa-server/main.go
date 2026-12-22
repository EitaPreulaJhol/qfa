// Command qfa-server is the qfa control plane: it manages QEMU VMs through
// Docker (or as processes of the host: macOS) and serves them to agents over MCP.
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"qfa/internal/auth"
	"qfa/internal/native"
	"qfa/internal/syndbg"
	"strings"
	"syscall"
	"time"

	sdkauth "github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/activity"
	"qfa/internal/audit"
	"qfa/internal/bisect"
	"qfa/internal/build"
	"qfa/internal/dockerapi"
	"qfa/internal/gc"
	"qfa/internal/mcpserver"
	"qfa/internal/symcache"
	"qfa/internal/unixsock"
	"qfa/internal/vmm"
	"qfa/internal/webui"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// gdb reaches a VM's gdbstub through `target remote | qfa-server unixpipe <sock>`.
	if len(os.Args) == 3 && os.Args[1] == "unixpipe" {
		os.Exit(unixPipe(os.Args[2]))
	}
	// Tools for the Windows build container, which mounts this binary.
	if len(os.Args) > 1 && os.Args[1] == "mkcat" {
		os.Exit(mkcatMain(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "pehash" {
		os.Exit(pehashMain(os.Args[2:]))
	}
	// Docker's HEALTHCHECK: the server's /healthz (no curl in the image).
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(env("QFA_ADDR", ":7700")))
	}
	// Runs in a sidecar container sharing a Windows VM's network namespace
	// (see internal/syndbg): QEMU hv-syndbg UDP <-> unix socket.
	if len(os.Args) == 4 && os.Args[1] == "syndbg-relay" {
		if err := syndbg.Relay(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "syndbg-relay:", err)
			os.Exit(1)
		}
		return
	}
	addr := flag.String("addr", env("QFA_ADDR", ":7700"), "HTTP listen address (MCP at /mcp)")
	root := flag.String("root", env("QFA_ROOT", "/var/lib/qfa"), "data directory; must be the same absolute path on the Docker host")
	dockerHost := flag.String("docker", env("QFA_DOCKER_HOST", "unix:///var/run/docker.sock"), "Docker Engine API endpoint")
	qemuImage := flag.String("qemu-image", env("QFA_QEMU_IMAGE", "qemux/qemu:latest"), "default VM container image")
	buildImage := flag.String("build-image", env("QFA_BUILD_IMAGE", "qfa/build-linux:dev"), "container image for kernel/module builds")
	winBuildImage := flag.String("win-build-image", env("QFA_WIN_BUILD_IMAGE", "qfa/build-windows:dev"), "container image for Windows driver builds")
	workspaces := flag.String("workspaces", env("QFA_WORKSPACES", ""), "colon-separated host directories that may hold source trees for builds")
	symDir := flag.String("sym-cache", env("QFA_SYM_CACHE", ""), "persistent Windows symbol cache (default <root>/symcache)")
	symUpstream := flag.String("sym-upstream", env("QFA_SYM_UPSTREAM", symcache.DefaultUpstream), `symbol server the cache fetches from ("off": cache only)`)
	runtimeMode := flag.String("runtime", env("QFA_RUNTIME", "auto"), "what runs the VMs: docker (containers, KVM), native (QEMU processes of this host; HVF on macOS) or auto (native on macOS)")
	qemuBin := flag.String("qemu-bin", env("QFA_QEMU_BIN", ""), "native runtime: qemu-system-x86_64 (default: found in $PATH)")
	accel := flag.String("accel", env("QFA_ACCEL", "auto"), "native runtime: auto, hvf, kvm or tcg")
	stdio := flag.Bool("stdio", false, "serve MCP over stdin/stdout instead of HTTP")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dc, err := dockerapi.New(*dockerHost)
	if err != nil {
		log.Error("docker", "err", err)
		os.Exit(1)
	}
	var qemu *native.QEMU
	var vms vmm.Runtime = dc
	if useNative, err := nativeRuntime(*runtimeMode); err != nil {
		log.Error("runtime", "err", err)
		os.Exit(1)
	} else if useNative {
		if qemu, vms, err = openNative(*root, *qemuBin, *accel); err != nil {
			log.Error("native runtime", "err", err)
			os.Exit(1)
		}
		log.Info("native runtime", "qemu", qemu.Bin, "version", qemu.Version, "accel", qemu.Accel)
		if qemu.Why != "" {
			log.Warn("no hardware acceleration: VMs are emulated and slow", "why", qemu.Why)
		}
	} else {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if err := dc.Ping(pctx); err != nil {
			log.Error("cannot reach Docker", "host", *dockerHost, "err", err)
			os.Exit(1)
		}
		cancel()
	}

	if *symDir == "" {
		*symDir = filepath.Join(*root, "symcache")
	}
	syms := symcache.New(*symDir, *symUpstream)
	lim, gcAge, gcEvery, maxBuilds, err := limitsFromEnv()
	if err != nil {
		log.Error("limits", "err", err)
		os.Exit(1)
	}
	mgr, err := vmm.New(vmm.Config{Root: *root, QemuImage: *qemuImage, Runtime: vms, Native: qemu, Log: log, SymCache: syms, Limits: lim})
	if err != nil {
		log.Error("vmm", "err", err)
		os.Exit(1)
	}
	mgr.Recover(ctx)
	log.Info("limits", "max_vms", lim.MaxVMs, "max_ram_mib", lim.MaxRAMMiB, "max_cpus", lim.MaxCPUs, "max_builds", maxBuilds,
		"min_free_gib", lim.MinFreeGiB, "default_ttl", lim.DefaultTTL, "ttl_grace", lim.TTLGrace, "gc_age", gcAge, "gc_interval", gcEvery)
	go mgr.Janitor(ctx, time.Minute)
	go mgr.Collect(ctx)
	go mgr.BackupScheduler(ctx)
	go mgr.RuleEngine(ctx)

	al, err := audit.Open(filepath.Join(*root, "audit.jsonl"))
	if err != nil {
		log.Error("audit", "err", err)
		os.Exit(1)
	}
	var ws []string
	for _, w := range strings.Split(*workspaces, ":") {
		if w = strings.TrimSpace(w); w != "" {
			ws = append(ws, w)
		}
	}
	// Driver builds go into the symbol cache, so kd finds their PDBs (and
	// images) through the default symbol path.
	publish := func(st build.Status) {
		if st.Kind != "windriver" || st.State != "succeeded" {
			return
		}
		k, err := syms.AddPE(st.Artifacts[st.Name+".sys"], st.Artifacts[st.Name+".pdb"])
		if err != nil {
			log.Warn("publish driver symbols", "build", st.ID, "err", err)
			return
		}
		log.Info("driver symbols published", "build", st.ID, "pdb", k.PDB)
	}
	tool, err := installTool(*root)
	if err != nil {
		log.Warn("no build tool copy; Windows driver packages (INF + catalog) disabled", "err", err)
	}
	bld := build.New(build.Config{Root: *root, Image: *buildImage, WinImage: *winBuildImage, QemuImage: env("QFA_QEMU_BUILD_IMAGE", "qfa/build-qemu:dev"), Docker: dc, Workspaces: ws, Log: log, OnSuccess: publish, Tool: tool,
		MaxRunning: maxBuilds, MinFreeGiB: lim.MinFreeGiB})
	for _, st := range bld.List() {
		publish(st) // builds from before the cache existed
	}
	bis := bisect.New(*root, bld, mgr, log)
	srv := mcpserver.New(mgr, bld, bis, al)
	act := activity.New(500)
	srv.Activity = act
	// Access control (QFA_AUTH=users): users, roles, API tokens.
	authMode := strings.ToLower(strings.TrimSpace(os.Getenv("QFA_AUTH")))
	if authMode != "" && authMode != "off" && authMode != "users" {
		log.Error("QFA_AUTH: off (default) or users", "value", authMode)
		os.Exit(1)
	}
	users, err := auth.Open(*root, authMode == "users", os.Getenv("QFA_TOKEN"), os.Getenv("QFA_ADMIN_PASSWORD"), log)
	if err != nil {
		log.Error("auth", "err", err)
		os.Exit(1)
	}
	srv.Auth = users
	col := &gc.Collector{Root: *root, Bld: bld, Bis: bis, Mgr: mgr, Log: log}
	srv.GC, srv.GCAge = col, gcAge
	if gcAge > 0 && gcEvery > 0 {
		// Automatic cleanup, and sooner when the disk runs low.
		go col.Loop(ctx, gcEvery, uint64(2*lim.MinFreeGiB)<<30, gc.Options{OlderThan: gcAge})
	}

	if *stdio {
		if err := srv.MCP().Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
			log.Error("mcp stdio", "err", err)
			os.Exit(1)
		}
		return
	}

	mux := http.NewServeMux()
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv.MCP() }, nil)
	if users.Enabled() {
		// Every MCP client names itself: QFA_TOKEN (an admin) or a user's API token.
		verify := func(_ context.Context, tok string, _ *http.Request) (*sdkauth.TokenInfo, error) {
			id := users.Verify(tok)
			if id == nil {
				return nil, sdkauth.ErrInvalidToken
			}
			return &sdkauth.TokenInfo{UserID: id.User, Extra: map[string]any{"identity": id}}, nil
		}
		mux.Handle("/mcp", sdkauth.RequireBearerToken(verify, &sdkauth.RequireBearerTokenOptions{AllowMissingExpiration: true})(mcpHandler))
	} else {
		mux.Handle("/mcp", requireToken(os.Getenv("QFA_TOKEN"), mcpHandler))
	}
	novnc := ""
	for _, d := range []string{os.Getenv("QFA_NOVNC"), filepath.Join(*root, "novnc"), "/usr/share/novnc"} {
		if _, err := os.Stat(filepath.Join(d, "core", "rfb.js")); d != "" && err == nil {
			novnc = d
			break
		}
	}
	if novnc == "" {
		log.Warn("noVNC not found: the web UI has no live display (QFA_NOVNC, or QFA_ROOT/novnc)")
	}
	var uiHosts []string
	for _, h := range strings.Split(os.Getenv("QFA_UI_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			uiHosts = append(uiHosts, h)
		}
	}
	mux.Handle("/ui/", webui.Handler(webui.Config{Manager: mgr, Builder: bld, Activity: act, Runtime: vms, GC: col, GCAge: gcAge, System: func() any { return srv.SystemStatus() }, Tools: srv.UI(), Access: srv,
		Root: *root, NoVNC: novnc, Token: os.Getenv("QFA_TOKEN"), Auth: users, Hosts: uiHosts, Log: log}))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusSeeOther) })
	mux.HandleFunc("/healthz", healthz(dc, qemu, *root, *qemuImage, lim.MinFreeGiB))

	hs := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("qfa-server listening", "addr", *addr, "root", *root, "mcp", "/mcp", "ui", "/ui/", "token", os.Getenv("QFA_TOKEN") != "", "users", users.Enabled())
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("http", "err", err)
		os.Exit(1)
	}
}

// unixPipe copies stdin/stdout to a unix socket (paths of any length).
func unixPipe(path string) int {
	c, err := unixsock.Dial(context.Background(), path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "unixpipe:", err)
		return 1
	}
	go func() {
		_, _ = io.Copy(c, os.Stdin)
		c.Close()
	}()
	_, _ = io.Copy(os.Stdout, c)
	return 0
}

// requireToken enforces "Authorization: Bearer <token>" when token is set.
func requireToken(token string, next http.Handler) http.Handler {
	if token == "" {
		return next
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := []byte(strings.TrimSpace(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
