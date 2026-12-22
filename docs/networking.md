[qfa](../README.md) › Networking

# Networking

## Networks

`vm_create network=` picks what the guest can reach:

| Network | The guest reaches |
|---|---|
| `none` (default) | nothing: no NIC |
| `isolated` | the internet only. A firewall in the VM's container rejects the host, the LAN and every private, link-local, CGNAT and multicast range (the guest sees "No route to host"); DNS goes only to the container's resolvers. For downloads in guests running untrusted code. |
| `nat` | anything the host can reach, the host's own services and the LAN included |

`vm_reconfigure network=` changes it later (the VM stopped). `vm_network`
lists a VM's NICs (name, model, MAC, link) with the guest's interface and
addresses for each (from the guest agent), and `link=down|up` unplugs or
plugs a NIC's cable on a running VM (the guest sees the carrier change;
qfa keeps the state, QEMU does not report it, and a boot plugs every cable
back in).

The `isolated` rules are installed before QEMU starts and fail closed: if
they cannot be, the VM is not created. A host with a public address on its
own interface is reachable through that address; put such hosts behind
their own firewall.

## Ports, firewall and cloud-init

| Tool | What it does |
|---|---|
| `vm_ports` | Forwards host ports to a stopped VM's guest ports (network `nat` or `isolated`), e.g. host 2222 to guest 22; bound to `127.0.0.1` unless `bind` says otherwise (`0.0.0.0`: reachable from the network). Docker publishes the VM container's port; the container forwards it to the guest. |
| `vm_firewall` | Filters what reaches the guest (`in`: forwarded ports, other containers) and what it sends (`out`): rules in order, the first match decides (`accept`, `drop`, `reject`; protocol, port, remote network), the rest follows the `in`/`out` policy; replies always pass. iptables in the VM container; changes apply at once, also while the VM runs. |
| `network_status` | Every VM's network: mode, container address, NICs and the guest's addresses, forwarded ports, the firewall's state. |
| `image_manage action=import` | Makes an image of a disk image by URL (a Linux cloud image: qcow2, raw `.img`, `.xz`), as a task. |
| `vm_cloudinit` | cloud-init for a cloud image's VM (also `vm_create cloud_init=…`): a user with sudo, password, SSH keys, hostname, packages, commands; installs `qemu-guest-agent` unless `agent=false`. A NoCloud seed (ISO 9660, label `cidata`) on a read-only virtio disk; a changed configuration applies again at the next boot. |

In the web UI: the *Network* page, a VM's *Network* tab (forwarded ports),
its *Firewall* and *Cloud-Init* tabs, and *Storage → Images → Import from
URL*.
