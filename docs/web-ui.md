[qfa](../README.md) › Web UI

# Web UI

`http://127.0.0.1:7700/ui/` (the server's own port) shows what the VMs and
the agents working with them are doing. It follows DeepLook's visual model
(the HP Service Manager look): a blue top bar with host usage and a "Go to"
field (Ctrl+K), a flat navigator (Overview, New VM or ISO deploy, Storage,
Network, Tasks, Agent activity, Tools, Builds: no folders; the VMs and builds are listed in their
pages, and a VM's page opens in a tab of its own), document tabs for the open pages, and record pages whose
parts sit in tabs (arrow keys move between them; each page remembers its
tab for the session). It follows the system's light or dark
theme; the button in the top bar switches to the other one, and switching
back to the system's returns to following it. The pages:

- **Storage:** *Images* (new VM, copy, rename, describe, delete; which
  VMs use each), *ISOs*, *Backups* (restore, delete; also of destroyed
  VMs) and *Usage* (what each kind of content takes).
- **Network:** every VM's mode, addresses, MACs, forwarded ports and
  firewall state.
- **Tasks:** long operations with their progress and logs (stop a running
  one), and the host's usage graphs.
- **Overview:** tabs *Virtual machines* (with **New VM…**, **Deploy from
  ISO…**, and bulk actions on the selected VMs: start, stop, force stop,
  destroy, and *Set network*, which stops, changes and starts the running
  ones), *Host and limits*, *Leftovers* and *Latest builds*.
- **New VM:** pick a system, a size and a name; the page follows the
  download, creation and first boot, then shows how to sign in, or hands the
  task to an agent. **All options** opens
  a wizard, as Proxmox's *Create: Virtual Machine*. Its steps
  are *General*, *OS*, *System*, *Hardware*, *Network*, *Cloud-Init* and
  *Confirm*; a step appears only when it applies.
  - A VM is made from an image, or from an installation ISO: the OS step
    holds the ISO store (upload, download from a URL, delete), and qfa
    installs the ISO, saves the disk as an image and makes the VM from it.
  - Fields are filled in from the image or the ISO and from what qfa's
    limits leave.
  - Only the common settings show. *Advanced* adds the rest: setup
    profiles, CPU profile, Secure Boot, VBS, kernel and QEMU builds,
    cloud-init packages and commands, the Windows install's debugging
    options. The choice is remembered.
  - *Confirm* lists everything before anything is created; in advanced
    mode it also shows the `vm_create` call.
- **VM:** actions and a summary line, then tabs *Display and console*,
  *Events*, *Agent activity* (the VM's own tool calls), *Debug*,
  *Graphs* (CPU, memory, network, disk; last hour, day or week),
  *Snapshots*, *Backup* (back up now, schedule, restore), *Hardware* (CPU profile, RAM, vCPUs; disks: grow, add,
  remove; the CD drive: insert and eject while running, boot order;
  hot-plugged test devices), *Network* (NICs, addresses, cable, traffic
  capture, network mode, forwarded ports), *Firewall* (policies and
  rules, applied live), *Cloud-Init* (user, keys, packages, commands), *Options* (name, notes, tags, autostart,
  protection, lifetime, clone, save as image) and *Tools*. Changes that
  need the VM stopped stop and restart it after asking. An ISO VM shows its deploy's state, with *Finish
  deploy now*.
- **Agent activity:** every tool call, filterable by tool, VM and errors.
- **Tools:** every MCP tool, in tabs by area (Windows kd, gdb and memory,
  snapshots, tracing, devices, guest, VM lifecycle, builds, system).
- **Builds:** every build, with kernel, source and error.

In detail:

- **VMs:** each VM's state (running, paused, guest-panicked, record/replay,
  gdb or kd attached), and its CPU and memory use. The header shows host
  load, memory and free disk under `QFA_ROOT`.
- **Display:** live, through noVNC. QEMU serves VNC on unix sockets in the
  VM's run dir (`vnc.sock` for plain RFB, `vnc-ws.sock` as a WebSocket), and
  the UI proxies the WebSocket. It opens view-only; untick that to type and
  click, or send Ctrl+Alt+Del. VMs created before this feature show a
  screenshot every 3 s. Record/replay VMs have no display.
- **Serial console:** streamed live, with a line input and Ctrl-C.
- **Starting VMs:** while a VM's container runs but qfa is not attached
  to QEMU yet, it shows as *starting*, and the display and console open
  when QEMU answers.
- **Stopped VMs:** a VM whose container is not running shows as *stopped*:
  its page says so, and the display, serial console and VM actions are off
  (Destroy stays). They come back on their own when the VM runs again.
- **Events:** crashes, oopses, lifecycle and debugger events, as they happen.
- **Actions:** start, stop, force stop, pause, resume, reset, screenshot
  and destroy; stop, force stop and destroy ask first. *Stop* asks the guest
  to shut down and kills it after 30 s; *force stop* kills it at once (a hung
  guest, or an agent stuck on it). Both keep the disk, and *start* boots the
  VM again from it (a cold boot; record/replay VMs cannot be restarted). On
  the Overview, VMs can be selected for the same actions in bulk.
- **Leftovers (pruning):** the Overview lists VM containers qfa has no
  metadata for, and VM directories (disks) with no container, with their
  size; each can be removed after confirmation.
- **Agent activity:** every MCP tool call as it starts and finishes, with
  its arguments, result (shortened) and duration. Each VM page lists its
  own calls. Actions taken in the UI appear there too, as `ui:<action>`
  in session `web-ui`.
- **Tools:** each tool opens to a form built from its input schema
  (required arguments first, `vm_id` fields suggest the VMs; a list is one
  item per line), runs it and shows the result: a debugger's or command's
  output as a console, images (`screen_capture`), the full JSON, and an
  *Open VM* link after `vm_create`. The UI calls the tools in process
  through an in-memory MCP session, so they go through the same handlers,
  limits and audit log as an agent's, and show in the activity feed in
  session `web-ui`. A tool marked destructive asks first. A call keeps
  running if the page is closed (up to 2 h). A VM page's *Tools* tab
  lists the tools that take a VM, with `vm_id` filled in.
- **Debug:** a console for the VM's debugger: the Windows kernel's kd, the
  Windows hypervisor's kd (`target=hypervisor`), or gdb. *Attach…* and
  *Configure the target…* are the `kd_attach`/`dbg_attach` and
  `kd_configure` forms; then Break, Go, Detach, quick commands (registers,
  stack, modules, `!analyze -v`) and a command line with history (↑/↓) and
  a wait. The state (broken, running) comes from the VM's kd sessions.
- **Snapshots:** the VM's snapshots, with create (optionally
  overwriting), restore and delete; restore and delete ask first.

Access: the UI accepts requests addressed to `localhost` or a loopback
address, or to a name listed in `QFA_UI_HOSTS` (comma-separated, for a
reverse proxy or tunnel). Anything else is refused, which stops a hostile
page from reaching it through DNS rebinding. Actions and the display
WebSocket must also be same-origin. When `QFA_TOKEN` is set, the UI asks
for it once and keeps it in an HttpOnly, SameSite=Strict cookie. With
`QFA_AUTH=users`, it asks for a user name and password instead (see *Users,
roles and API tokens*). Other sites
may link to the UI but not fetch, embed or post to it (Fetch Metadata), and
the page runs under a strict Content-Security-Policy: a per-request nonce
with `'strict-dynamic'`, Trusted Types required, no framing.
