// Package unixsock dials unix sockets whose path may exceed the kernel's
// sun_path limit (108 bytes), which happens easily with deep data dirs.
package unixsock

import (
	"context"
	"fmt"
	"net"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// maxPath leaves room for the terminating NUL in sun_path.
const maxPath = 100

// Dial connects to the unix socket at path. Long paths are reached through
// /proc/self/fd/<dirfd>/<name> of an O_PATH handle on the parent directory.
func Dial(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	if len(path) <= maxPath {
		return d.DialContext(ctx, "unix", path)
	}
	dirfd, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "unix", Err: err}
	}
	defer unix.Close(dirfd)
	short := fmt.Sprintf("/proc/self/fd/%d/%s", dirfd, filepath.Base(path))
	if len(short) > maxPath {
		return nil, fmt.Errorf("unixsock: socket name too long: %s", filepath.Base(path))
	}
	return d.DialContext(ctx, "unix", short)
}
