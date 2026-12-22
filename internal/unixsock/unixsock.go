// Package unixsock dials unix sockets whose path may exceed the kernel's
// sun_path limit (108 bytes), which happens easily with deep data dirs.
package unixsock

import (
	"context"
	"net"
)

// maxPath leaves room for the terminating NUL in sun_path (108 bytes on
// Linux, 104 on macOS).
const maxPath = 100

// Dial connects to the unix socket at path. Long paths are reached through
// a short alias of the parent directory (dialLong).
func Dial(ctx context.Context, path string) (net.Conn, error) {
	if len(path) <= maxPath {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	return dialLong(ctx, path)
}
