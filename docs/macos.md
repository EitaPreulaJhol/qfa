[qfa](../README.md) › macOS (HVF)

# macOS (HVF)

KVM does not exist on macOS, and Docker's Linux VM has no access to HVF. There
qfa-server runs on the Mac itself and each VM is a QEMU process with
`-accel hvf` (`QFA_RUNTIME=native`, the default on macOS).

```sh
brew install qemu          # Intel Macs: sudo port install qemu
make mac                   # builds with Docker, then runs the server; data in ~/qfa
```

`QFA_ROOT` must be on APFS (exFAT and network volumes have no unix sockets).
`QFA_QEMU_BIN` picks another QEMU, `QFA_ACCEL=tcg` turns HVF off.

Builds of kernels, modules and Windows drivers run in Docker, as on Linux,
after `make build-images`. The source lines of `cov_run`, `ioctl_send` and
crash reports come from `addr2line`, which macOS lacks: qfa runs the one in
`qfa/build-linux`, so keep Docker running for them.

What differs from Linux, and is refused with a reason rather than ignored:

| | macOS |
|---|---|
| Networks | `nat` and `none`. No `isolated`, no VM firewall: with `nat` the guest also reaches the Mac and its networks |
| Guests | Linux, and Windows from ready images with `boot_mode` `uefi` or `legacy` and the virtio drivers; they do not see RDTSCP and RDPID, whose MSR QEMU's HVF loses in snapshots and forks (Windows then blue-screens). No Windows installs, stealth, CPU profiles, record/replay or custom QEMU builds |
| gdb | HVF stops the guest and reads registers and memory, but cannot step or break: create the VM with `accel=tcg` for that. gdb itself is a separate install (`brew install gdb`, `sudo port install gdb +multiarch`; `QFA_GDB` names another) and needs no code signing here. Without `+multiarch`, MacPorts' gdb cannot read Linux's ELF files: no symbols of a qfa kernel (`dbg_trace` then takes the names from the guest) or of a process. `dbg_user` works with HVF too |
| VBS | Not on HVF: QEMU has no nested virtualization there. `vm_create vbs=true accel=tcg` runs Windows' hypervisor and Secure Kernel on an emulated AMD CPU, very slowly, with one vCPU (on several, they crash or hang in QEMU's emulation). It needs a QEMU built with `patches/0005-tcg-svm-virtual-interrupts.patch` (`QFA_QEMU_BIN`): others abort or hang when Windows starts. Good for looking at the Secure Kernel (`win_securekernel`, gdb), not for work in the guest: it takes ~5 minutes to boot, 10 seconds to run `cmd`, and PowerShell can take more than 5 minutes to start. `win_vbs` does without it there: about a minute for the state (up to 5 the first time), 15 to 20 for `enable` or `disable` with the reboot |
| Apple Silicon | qfa's guests are x86-64, so they are emulated (slow); HVF only runs arm64 guests there |
