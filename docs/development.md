[qfa](../README.md) › Developing qfa

# Developing qfa

```sh
make test     # go test -race in golang:1.25
make vet
make check    # gofmt, vet and tests: what CI (.github/workflows/ci.yml) runs
make hooks    # pre-commit hook: gofmt and vet before each commit
make build    # bin/qfa-server, bin/qfa
```

`make e2e` runs end-to-end scenarios (`e2e/`) against the running stack,
with real VMs, taking tens of minutes. `RUN=` selects scenarios:

| Scenario | Needs | Covers |
|---|---|---|
| `TestLinux` | `QFA_E2E_KERNEL` (or `QFA_E2E_LINUX_SRC`, built with preset `kasan`) | fork, gdb, `linux_dump` + drgn, `mem_analyze` |
| `TestWindows` | the `windows-11-dbg` image | WDM crash + kd, `crash_report`, Driver Verifier and `win_verifier`, INF install, KMDF PnP, `mem_analyze` |
| `TestFaults` | `QFA_E2E_FAULTS_KERNEL` (a build with preset `faults`) | `trace_run` (graph, events, kprobe), `fault_inject` scoped and sweep finding a double free |
| `TestDebugTools` | `QFA_E2E_KERNEL` | `net_capture`, `mem_diff` (command, snapshot), `device_add`/`device_del`, `session_timeline` |
| `TestCoverage` | `QFA_E2E_FUZZ_KERNEL` (a build with preset `fuzz`) | `cov_run` on a module's init |
| `TestWebUI` | `QFA_E2E_KERNEL` | overview, display WebSocket, console stream, activity feed, stop and start, Host check |
| `TestLifecycle` | `QFA_E2E_KERNEL` | `vm_stop`/`vm_start`, `vm_reset`, `vm_reboot` |
| `TestBisect` | `QFA_E2E_BISECT_SRC` (a repository made by `scripts/make-bisect-repo.sh`) | `kernel_bisect` finding the commit that introduces a crash |
| `TestQemuBuild` | `QFA_E2E_KERNEL` | `build_qemu` with qfa's patches, a VM on the result |
| `TestOps` | the `debian12-dbg` image (about 6 minutes) | quota errors, `/healthz`, `gc` dry run, the `isolated` network (internet yes, host and LAN no), a VM expiring and `vm_ttl` |
| `TestProfiles` | `debian12-dbg` with a `kasan` kernel build, `windows-11-dbg` and nested KVM (about 15 minutes) | the `qfa://guide` resource and prompts, `vm_create profile=linux-module`, and `profile=securekernel` up to a gdb hardware breakpoint hit in VTL1 |
| `TestReplay` | `QFA_E2E_RR=1` and `QFA_E2E_KERNEL` (about 30 minutes) | record, replay to the fault, `reverse-stepi`, `reverse-continue` |

```sh
QFA_E2E_KERNEL=<build> make e2e RUN=TestLinux
```
