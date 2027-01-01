[qfa](../README.md) › Running VMs

# Running VMs

How to create, change, copy, back up and expire VMs. For ready-made setups, see [profiles](profiles.md).

## From the command line

CLI (built with `make build`):

```sh
bin/qfa tools
bin/qfa call vm_create '{"image":"debian12","wait_for_serial":"login: ?$"}'
bin/qfa call serial_send '{"vm_id":"<id>","text":"root","expect":"# $"}'
bin/qfa call snapshot_create '{"vm_id":"<id>","name":"pre-load"}'
bin/qfa call events_wait '{"vm_id":"<id>","types":["crash"],"timeout_s":60}'
bin/qfa call snapshot_restore '{"vm_id":"<id>","name":"pre-load"}'
```

## VM lifecycle

Besides `vm_create` and `vm_destroy`, agents can power-cycle a VM without
losing it:

| Tool | What it does |
|---|---|
| `vm_reboot` | Orderly reboot: the guest agent asks the guest to reboot (services stop, disks flush); returns when QEMU sees the reset. Needs a running guest agent. |
| `vm_reset` | The reset button: QEMU restarts the machine at once, without the guest's knowledge. Works on a hung or panicked guest; a paused VM runs again. |
| `vm_stop` | Powers the VM off (ACPI, killed after 30 s; `force` kills it at once) and keeps its disk and snapshots. |
| `vm_start` | Boots a stopped VM again from its disk (a cold boot). |
| `vm_reconfigure` | Changes a stopped VM's RAM, vCPUs, network or CPU profile (`cpu=host` for the host's): its container is made again from the VM's settings (same disk, firmware variables, snapshots and stealth identity; a stealth VM's SMBIOS memory devices and NIC follow). `start=true` boots it afterwards. |

`vm_start`, `vm_reset` and `vm_reboot` can wait for the guest to be back:
`wait_for_serial` (a regex such as `login:`) or `wait_for_agent` (for
guests without a serial prompt, such as Windows), for `wait_timeout_s` (180)
at most. Record/replay VMs cannot be restarted, and a replay cannot be reset
or rebooted. The web UI has the same actions.

Many MCP clients give up on a call after 60 s, so these tools, and
`vm_create` with `wait_for_serial` or `profile` and `win_vbs`, answer after `wait` seconds
(default 45) even if the guest is not up yet: the answer then has a `task`,
and the work goes on without the client. `task_info task_id=... wait=45`
waits for it, as often as needed; once it has ended, its `result` is what the
call would have returned. In scripts, which can wait, pass a longer `wait`:

```sh
bin/qfa call vm_start '{"vm_id":"<id>","wait_for_agent":true,"wait_timeout_s":600,"wait":600}'
```

## Hardware, options, clones and storage

VM and storage administration, as tools (and in the web UI: a VM's
*Hardware* and *Options* tabs, the *Storage* page):

| Tool | What it does |
|---|---|
| `vm_disk` | A stopped VM's disks: `add_gib` adds an extra disk (`virtio`, or `sata` on qfa's AHCI controller; stealth VMs `sata` only), `remove` deletes one, `resize_gib` grows the VM's own disk (`resize=0`) or an extra one. Disks only grow; the guest extends its partitions. |
| `vm_cdrom` | A CD/DVD drive (SATA): `drive=true` adds it (stopped VM), `iso` inserts an ISO of the store (at once on a running VM), `iso=""` ejects, `boot=true` boots from it before the disk (a rescue ISO). |
| `vm_options` | Name, notes, tags; `autostart` (qfa starts the VM when qfa starts, e.g. after a host reboot); `protected` (`vm_destroy` and expiry refuse to destroy it). |
| `vm_clone` | Full clone of a stopped VM: a copy of its disks (an overlay stays an overlay of the same base image) and of its settings, hardware, notes and tags, with an identity of its own (MACs, stealth serials) and no snapshots. The clone boots. |
| `image_manage` | Images: `list` (size on disk, last change, the VMs made from each), `delete`, `rename`, `copy`, `update` (description; `cloud_init`: a cloud image, so the New VM wizard offers cloud-init; imported images are). An image VMs are made from cannot be deleted or renamed. |
| `storage_status` | QFA_ROOT's disk: free space, qfa's reserve, and what images, ISOs, VM disks, builds, artifacts, caches and workspaces take; each VM's disks. |

Hardware changes make the VM's container again from its settings (as
`vm_reconfigure` does), so the VM must be stopped; the web UI stops a
running VM, changes it and starts it again after asking. Extra disks and
the CD drive go to QEMU through `QFA_ARGS_FILE` (qfa's QEMU container: not
a Windows ISO install in `dockurr/windows`). A template is
an image: *Options → Save as image* (`image_create_from_vm`).

## Commands and files

`guest_exec` runs a command through the guest agent and waits for it. With
`background=true` it returns a task at once, for commands longer than an MCP
client waits: `task_info wait=N` waits for the exit code and output,
`task_cancel` and the timeout (default 1 h, at most 24 h) kill it with its
children. While it runs, the task's `output` has the last 8 KiB it wrote to
stdout and to stderr, the size of each in all, and when that was read (every
2 s). Programs that see no terminal often hold back what they print: `stdbuf
-oL`, `python -u`. The guest agent gives output only at the end, so qfa's
helper runs the command; where it cannot (a guest that is not x86-64), the
task's log says so and the output comes at the end. While a debugger holds
the VM paused, the task waits. A server restart loses track
of it; the command goes on in the guest.

| Tool | What it does |
|---|---|
| `guest_file_read` | Returns up to 1 MiB of a guest file, from `offset`. |
| `guest_file_pull` | Copies guest files of any size to the host, as a task. `*` and `?` match several (at most 64); `offset` and `max_bytes` take a part. |
| `artifact_save` | Keeps the VM's latest memory dump (`what=dump`; the next dump replaces it otherwise) or packet captures (`what=capture`). |
| `artifact_list` | The collected files: source, size, SHA-256, note, host path and `crash_seq`, the VM's latest crash event when the file was collected. |
| `artifact_delete` | Deletes one. |

```sh
bin/qfa call guest_file_pull '{"vm_id":"<id>","path":"C:\\Windows\\Minidump\\*.dmp","note":"0xD1 in mydrv"}'
bin/qfa call guest_exec '{"vm_id":"<id>","shell":"make -C /root/tests","background":true}'
```

Collected files are in `QFA_ROOT/collected/<vm>/<artifact>/` and stay when
the VM is destroyed; only `artifact_delete` removes them. A VM's *Files* tab
in the web UI collects, downloads and deletes them
(`GET /ui/api/artifacts/<id>`). With access control on, whoever may see the
VM may download them; once it is gone, its last owner and shares count.

## Hot-plug: device_add / device_del

Probe and remove paths without a reboot: `device_add` plugs any QEMU device
into a running VM (`edu` and `pci-testdev` test devices, `nvme`,
`virtio-blk-pci` or `usb-storage` disks with a fresh image of `disk_mib`,
`e1000e`...), on one of the spare PCIe root ports each VM gets (four;
`vm_create` `hotplug_ports` sets 1-8, or -1 for none);
`device_del` unplugs it and waits for the guest to let go (a timeout means
the driver's remove path is stuck, or the guest ignored the request);
`device_list` lists them. Linux guests need `CONFIG_HOTPLUG_PCI_ACPI`
(QEMU's q35 signals hot-plug through ACPI, not natively): distro kernels
have it, and so do qfa kernels built from now on.
Hot-added devices are VM state: unplug them before forking or restoring a
snapshot taken without them.

## Parallel forks

`vm_fork` clones a VM's current state into 1–8 new VMs that continue from the
same instant (same RAM, devices, CPU state and disk contents), so an agent can
try hypotheses or parameters side by side instead of restoring one VM in
series:

```sh
bin/qfa call snapshot_restore '{"vm_id":"<id>","name":"pre-load"}'   # optional: fork from a snapshot
bin/qfa call vm_fork '{"vm_id":"<id>","count":3}'                    # -> clones: [...]
bin/qfa call guest_exec '{"vm_id":"<clone1>","shell":"insmod /root/mydrv.ko mode=1"}'
bin/qfa call guest_exec '{"vm_id":"<clone2>","shell":"insmod /root/mydrv.ko mode=2"}'
```

The source is paused while its state is captured, then continues: its top
disk layer (what the VM wrote over its base image) is frozen into a read-only
file with `blockdev-backup sync=top`, and its RAM and device state is saved
once by a migration to a file (`mapped-ram`, so zero pages are skipped). Each
clone gets a copy-on-write overlay on that layer (shared through hard links,
freed with the last clone) and loads the state with `-incoming`, which takes
seconds. Clones keep the source's NIC MACs (QEMU refuses device state whose
PCI config differs), start without snapshots, and are ordinary VMs
(`fork_of` in `vm_status`); forks of forks work. The pause is dominated by
writing the state, about the guest's RAM in use: seconds on an NVMe disk,
minutes on a slow one (measured: 4 GB Windows guest, 345 s on a SATA SSD
writing 17 MB/s). VMs with `hv_syndbg` (not migratable) or with kd attached
cannot be forked.

## Backups, tasks and usage graphs

| Tool | What it does |
|---|---|
| `backup_create` | Backs a VM up into `QFA_ROOT/backups/<vm>/<time>/`: its disks flattened (independent of the base image) and compressed, its firmware variables and settings. A running VM keeps running by default (`mode=live`): QEMU copies its disks as they were when the backup started (`blockdev-backup`, all disks at one point in time) while the guest keeps writing. With a guest agent, the guest's file systems are frozen (`guest-fsfreeze`; VSS on Windows) for that instant only, under a second, so the copy is consistent (`fs_frozen` in `backup_list`). Alternatives: paused while its disk files are copied (`mode=suspend`, crash-consistent, like a power cut), or shut down and started again (`mode=stop`). The compression runs afterwards. |
| `backup_restore` | Makes a new VM from a backup (the backed-up VM, if it still exists, is left alone), with a new identity, or the old one (`same_identity`) once that VM is gone. Works when the base image is gone. |
| `backup_list`, `backup_delete` | The backups, also of destroyed VMs. |
| `backup_schedule` | Backs a VM up every `every` (e.g. `24h`), keeping its `keep` newest scheduled backups. |
| `task_list`, `task_info`, `task_cancel` | Long operations (backups, restores, image copies and imports, clones, ISO installs) as tasks: state, progress, log; `task_info wait=N` waits for one. `vm_clone` and `image_manage action=copy` wait for the copy unless `background=true`, which returns the task. Cancelling an ISO install's task destroys the install VM. One backup or restore runs at a time, the others queue. Kept in `QFA_ROOT/tasks.jsonl`. |
| `vm_metrics` | Usage history of a VM or the host: CPU, memory, network and disk throughput (host: CPU, memory, load), over the last hour (10 s points), day (5 min) or week (30 min). Kept in `QFA_ROOT/metrics.json`. |

In the web UI: a VM's *Graphs* and *Backup* tabs, *Storage → Backups*, and
the *Tasks* page (the task log, each task's log, and the host's graphs).

## Limits, lifetimes and cleanup

qfa refuses work that would overload the host, with an error naming what
is in use and what to stop (`system_status` shows the same):

| Variable | Default | Limits |
|---|---|---|
| `QFA_MAX_VMS` | 16 | VMs, running or stopped |
| `QFA_MAX_RAM_MIB` | 75% of the host's RAM | RAM of running VMs (`vm_create`, `vm_start`, all the clones of a `vm_fork`, `repro_run` or `experiment_run` up front) |
| `QFA_MAX_CPUS` | 2x the host's CPUs | vCPUs of running VMs |
| `QFA_MAX_BUILDS` | 2 | builds running at once; more wait in state `queued` |
| `QFA_MIN_FREE_GIB` | 20 | free space kept on `QFA_ROOT`'s filesystem: VMs, snapshots, fork states, memory dumps (sized as the VM's RAM) and builds (~5 GiB) are refused below it |

`0` disables a limit. VMs expire: after `QFA_DEFAULT_TTL` (24h) a VM is
stopped (event `expired`), and `QFA_TTL_GRACE` (24h) later destroyed.
`vm_create ttl=` sets another lifetime (`none`: no expiry), `vm_ttl`
extends it or pins the VM (pinned VMs never expire); in the web UI, **Keep**
and **+24 h** on a VM's page. VMs created before lifetimes existed have
none.

`gc` frees disk: builds (kernels, modules, drivers, QEMU) and bisections
finished more than `older_than` ago (default `QFA_GC_AGE`, 7d), and object
directories no remaining build uses, and kernel symbols (`kernel_symbols`)
unused for as long. It keeps builds a VM boots or runs
on, modules' kernels, running work, and the latest successful build of
each source tree and configuration. It is a dry run unless
`dry_run=false`. The server runs it every `QFA_GC_INTERVAL` (6h) and when
free space drops below twice the floor (`QFA_GC_AGE=off` disables that);
the web UI's **Clean up old builds…** previews and runs it. VM directories
without a VM are only reported (they are listed under Leftovers).

The compose file's health check calls `qfa-server healthcheck`, which asks
`/healthz`: Docker through the proxy, the VM image, `QFA_ROOT` writable and
above the free-space floor (HTTP 503 and the failing check otherwise).
