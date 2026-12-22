# qfa: QEMU for Agents

Disposable VMs for low-level Linux and Windows kernel and driver work, driven
by AI agents over MCP and by people in a web UI. Linux hosts use KVM, Macs
HVF.

- **A VM from nothing in one step:** pick a system, press Create; agents call
  `vm_quick_create`.
- **Break it, go back:** copy-on-write disks, snapshots with RAM restored in
  under 5 seconds, a running VM forked into up to 8.
- **Crashes explained:** detected as they happen, with a symbolized stack,
  the culprit and its source lines.
- **Kernel tools included:** gdb and kd, crash dumps, Volatility, fault
  injection, tracing, coverage, record/replay, bisection.
- **Runs as a small Proxmox:** backups, networks and firewall, users and
  per-VM permissions, an audit log of what each agent did.

> [!WARNING]
> **Experimental.** qfa is a personal project, without releases or a stable
> API. The macOS (HVF) path was tested live only on an Intel Mac with
> Debian 13. The Linux (KVM) path has not been run end to end since VMs
> can also run without Docker; if it breaks, please open an issue. Access
> control is off by default: keep the server on localhost, or read
> `deploy/.env.example` before you expose it.

## Quick start

You need a Linux host with KVM (`/dev/kvm`) and Docker; everything, builds
included, runs in containers. On a Mac, see [macOS](docs/macos.md).

```sh
cp deploy/.env.example deploy/.env       # set QFA_ROOT (absolute path)
make up                                  # builds the images, starts the server
claude mcp add --transport http qfa http://127.0.0.1:7700/mcp
```

Then make a VM, either way:

- **In the browser:** open <http://127.0.0.1:7700/> and click **New VM**. Pick
  Debian, Ubuntu, Fedora, Rocky or Arch; qfa downloads and verifies the image,
  waits for the first boot and shows how to sign in.
- **As an agent,** or from the command line (`make build`):

  ```sh
  bin/qfa call vm_quick_create '{"os":"debian-13","name":"web","packages":["nginx"],"wait":600}'
  # -> task {step: ready, result: {vm_id, guest_agent: true, ...}}
  ```

**Hand to an agent** on a VM's page turns it into a prompt for your agent.
Agents find the conventions in the resource `qfa://guide`; `bin/qfa tools`
lists every tool.

## Documentation

| Using qfa | |
|---|---|
| [Running VMs](docs/vms.md) | command line, lifecycle, hardware, forks, backups, limits and expiry |
| [Profiles](docs/profiles.md) | a whole debugging setup in one call |
| [Images and ISOs](docs/images.md) | your own images, Windows, installing from an ISO |
| [Networking](docs/networking.md) | network modes, forwarded ports, firewall, cloud-init |
| [Web UI](docs/web-ui.md) | what each page does |
| [Users and API tokens](docs/users.md) | optional sign-in, roles, per-VM access |
| [macOS](docs/macos.md) | running on HVF, and what differs from Linux |

| Kernel and driver work | |
|---|---|
| [Linux](docs/linux.md) | building kernels and modules, gdb, record/replay, fault injection, tracing, coverage, bisection |
| [Windows](docs/windows.md) | building and loading drivers, kd, symbols, Secure Kernel, the hypervisor |
| [Crashes and memory](docs/crashes.md) | crash reports, dumps, Volatility, memory diffs, packet capture |
| [Stealth and CPU profiles](docs/stealth.md) | VMs that look like real hardware, for security research; read its notice first |

| Working on qfa | |
|---|---|
| [Development](docs/development.md) | tests, checks, the end-to-end suite |
| [qfa's QEMU](docs/qemu.md) | the patches, and building your own QEMU |
| [Design and roadmap](docs/PLAN.md) | in Portuguese |

## Credits

On Linux, VMs run in [qemus/qemu](https://github.com/qemus/qemu) containers, with
qfa's own build of QEMU.

The web UI's icons (`internal/webui/static/icons`) come from the **Silk**
icons by Mark James ([FamFamFam](http://www.famfamfam.com/lab/icons/silk/)),
licensed under [Creative Commons Attribution 2.5](https://creativecommons.org/licenses/by/2.5/),
in the SVG versions DeepLook uses.

## License

qfa is licensed under the [Apache License 2.0](LICENSE), except:

- `patches/`: changes to QEMU, its guest agent (`patches/qga`) and edk2/OVMF
  (`patches/ovmf`). They are under the license of the upstream files they
  change: for QEMU mostly GPL-2.0-or-later, for edk2 BSD-2-Clause-Patent.
- Files that name another license in their header, such as
  `examples/linux/qfa_hello/qfa_hello.c` (GPL-2.0).
- The icons, see [Credits](#credits).

Windows, the distributions' images, QEMU, noVNC and the other software qfa
downloads or builds are not part of this repository and keep their own
licenses.
