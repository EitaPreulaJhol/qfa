package unixsock

import (
	"context"
	"fmt"
	"net"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// dialLong goes through /proc/self/fd/<dirfd>/<name> of an O_PATH handle on
// the parent directory.
func dialLong(ctx context.Context, path string) (net.Conn, error) {
	dirfd, err := unix.Open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: "unix", Err: err}
	}
	defer unix.Close(dirfd)
	short := fmt.Sprintf("/proc/self/fd/%d/%s", dirfd, filepath.Base(path))
	if len(short) > maxPath {
		return nil, fmt.Errorf("unixsock: socket name too long: %s", filepath.Base(path))
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", short)
}
