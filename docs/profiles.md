[qfa](../README.md) › Profiles: standard setups

# Profiles: standard setups

Agents start from a **profile** instead of assembling a VM field by field, so
every session begins from the same, known state. `vm_create profile=NAME`
builds the whole setup in one call (kernel, network, debugger VM with kd
attached, VBS, snapshot `clean`) and returns it with the playbook of next
steps in `profile.next`. After 45 s (`wait`) it returns a task instead, whose
result has all that (`task_info`), and the setup goes on; `task_cancel`
destroys the VMs made so far:

| Profile | Setup | Ready in |
|---|---|---|
| `linux-module` | `debian12-dbg`, newest `kasan` kernel build, no network, snapshot `clean` | ~20 s |
| `linux-fault` | the same with the `faults` preset (for `fault_inject`) | ~20 s |
| `linux-net` | `kasan` kernel, `isolated` network (for `net_capture`, `device_add` NICs) | ~20 s |
| `windows-driver` | `windows-11-dbg` target + debugger VM, kd over kdcom attached, snapshot `clean` | ~2.5 min |
| `windows-kernel-debug` | the same over KDNET (target without Hyper-V enlightenments, ~13x faster kd) | ~3 min |
| `securekernel` | VBS target (nested VT-x, VBS running), kd attached, `securekernel.exe` located with symbols, snapshot `clean` | ~6 min |
| `bisect` | defaults for `kernel_bisect profile=bisect` (image, `kasan` preset, timeouts) | — |

```sh
qfa call vm_profiles                       # the profiles and their playbooks
qfa call vm_create '{"profile":"linux-module","name":"ext4-uaf"}'
# -> vm {id, profile, kernel_build}, profile {setup, snapshot: "clean", next: [...]}
```

Fields given with the profile override it (`ram`, `cpus`, `kernel`,
`network`, `ttl`...). Linux profiles boot the newest successful kernel build
with their preset; without one, `vm_create` says which `build_linux_kernel`
to run. If a step fails, the VMs it created are destroyed and the error lists
the steps that ran.

Custom profiles, or changes to the built-in ones, are JSON files in
`$QFA_ROOT/profiles/` (one per file, same fields as `vm_profiles` shows):

```json
{"name": "team-net", "os": "linux", "image": "debian12-dbg", "kernel_preset": "kasan",
 "network": "isolated", "ram": "8G", "wait_for_serial": ":~# $", "snapshot": "clean",
 "next": ["net_capture start", "..."]}
```

The MCP server also offers the conventions to the agents: the resource
`qfa://guide` (profiles, naming, snapshots `clean`/`pre-load`, networks, which
debugger connects to what) and one prompt per profile (argument `task`) with
its playbook. The profile a VM came from shows in `vm_list`, the web UI and
the session timeline.
