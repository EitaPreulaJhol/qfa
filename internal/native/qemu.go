package native

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"qfa/internal/unixsock"
)

func dialUnix(path string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return unixsock.Dial(ctx, path)
}

// QEMU is the host's QEMU and what it can do here.
type QEMU struct {
	Bin     string // qemu-system-x86_64
	Version string
	// Accel: hvf (macOS), kvm (Linux) or tcg (emulation: slow). Why says
	// why it is tcg.
	Accel string
	Why   string
	// FirmwareCode, FirmwareVars: UEFI for x86-64 and its variable store's
	// template.
	FirmwareCode, FirmwareVars string
}

// binDirs are where package managers put QEMU, besides $PATH (a server
// started by launchd has a bare one).
var binDirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"}

// Detect finds QEMU (bin, or in $PATH and the usual places) and picks the
// accelerator: accel ("" or auto: the best that works here).
func Detect(bin, accel string) (*QEMU, error) {
	const name = "qemu-system-x86_64"
	if bin == "" {
		if p, err := exec.LookPath(name); err == nil {
			bin = p
		}
		for _, d := range binDirs {
			if p := filepath.Join(d, name); bin == "" && isFile(p) {
				bin = p
			}
		}
	}
	if bin == "" {
		return nil, errors.New("QEMU not found: install it (macOS: `brew install qemu`, or `sudo port install qemu` on Intel Macs), or set QFA_QEMU_BIN to qemu-system-x86_64")
	}
	bin, err := filepath.Abs(bin)
	if err != nil {
		return nil, err
	}
	q := &QEMU{Bin: bin}
	out, err := run(bin, "", "--version")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", bin, err)
	}
	q.Version, _, _ = strings.Cut(strings.TrimPrefix(out, "QEMU emulator version "), "\n")
	if err := q.pickAccel(accel); err != nil {
		return nil, err
	}
	return q, q.findFirmware()
}

func (q *QEMU) pickAccel(want string) error {
	best := map[string]string{"darwin": "hvf", "linux": "kvm"}[runtime.GOOS]
	switch want {
	case "", "auto":
		if runtime.GOARCH != "amd64" {
			// Hardware virtualization runs guests of the host's architecture.
			q.Accel, q.Why = "tcg", "this host is "+runtime.GOARCH+" and qfa's guests are x86-64: they are emulated"
			return nil
		}
		if best != "" {
			err := q.probe(best)
			if err == nil {
				q.Accel = best
				return nil
			}
			q.Why = best + " does not work here: " + err.Error()
		}
		q.Accel = "tcg"
		return nil
	case "tcg":
		q.Accel, q.Why = "tcg", "asked for with QFA_ACCEL"
		return nil
	case "hvf", "kvm":
		if err := q.probe(want); err != nil {
			return fmt.Errorf("QFA_ACCEL=%s: %w", want, err)
		}
		q.Accel = want
		return nil
	}
	return fmt.Errorf("QFA_ACCEL=%s: want auto, hvf, kvm or tcg", want)
}

// probe starts a machine-less QEMU on the accelerator: what "-accel help"
// lists is only what was built in, not what the host allows (HVF needs the
// hypervisor entitlement and VT-x).
func (q *QEMU) probe(accel string) error {
	out, err := run(q.Bin, "quit\n", "-accel", accel, "-machine", "none", "-display", "none", "-monitor", "stdio")
	if err != nil {
		if l := strings.TrimSpace(out); l != "" {
			return errors.New(l)
		}
		return err
	}
	return nil
}

// findFirmware looks where this QEMU keeps its firmware, then where Linux
// distributions keep OVMF.
func (q *QEMU) findFirmware() error {
	out, err := run(q.Bin, "", "-L", "help")
	if err != nil {
		return fmt.Errorf("%s -L help: %w", q.Bin, err)
	}
	var pairs [][2]string
	for _, d := range strings.Fields(out) {
		pairs = append(pairs, [2]string{filepath.Join(d, "edk2-x86_64-code.fd"), filepath.Join(d, "edk2-i386-vars.fd")})
	}
	for _, d := range []string{"/usr/share/OVMF", "/usr/share/edk2/x64"} {
		pairs = append(pairs, [2]string{filepath.Join(d, "OVMF_CODE_4M.fd"), filepath.Join(d, "OVMF_VARS_4M.fd")})
	}
	for _, p := range pairs {
		if isFile(p[0]) && isFile(p[1]) {
			q.FirmwareCode, q.FirmwareVars = p[0], p[1]
			return nil
		}
	}
	return errors.New("no UEFI firmware found beside QEMU (edk2-x86_64-code.fd)")
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func run(bin, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// CheckRoot fails when root's file system cannot hold VMs: their control
// sockets need unix sockets, which exFAT and most network volumes lack.
func CheckRoot(root string) error {
	if strings.Contains(root, ",") {
		return fmt.Errorf("QFA_ROOT %s: QEMU's options cannot have a comma in a path", root)
	}
	dir, err := os.MkdirTemp(root, ".probe-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// Bound through a short alias: the path itself may be too long.
	tmp, err := os.MkdirTemp("/tmp", "qfa-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Symlink(dir, filepath.Join(tmp, "d")); err != nil {
		return err
	}
	ln, err := net.Listen("unix", filepath.Join(tmp, "d", "s"))
	if err != nil {
		return fmt.Errorf("QFA_ROOT %s is on a file system without unix sockets (exFAT, a network volume): put it on an APFS disk, e.g. ~/qfa (%w)", root, err)
	}
	return ln.Close()
}
