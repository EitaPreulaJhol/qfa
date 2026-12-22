//go:build !linux

package unixsock

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// dialLong goes through a symlink to the parent directory in a private
// directory under /tmp ($TMPDIR is itself long on macOS), removed once
// connected.
func dialLong(ctx context.Context, path string) (net.Conn, error) {
	tmp, err := os.MkdirTemp("/tmp", "qfa-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := os.Symlink(dir, filepath.Join(tmp, "d")); err != nil {
		return nil, err
	}
	short := filepath.Join(tmp, "d", filepath.Base(path))
	if len(short) > maxPath {
		return nil, fmt.Errorf("unixsock: socket name too long: %s", filepath.Base(path))
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", short)
}
