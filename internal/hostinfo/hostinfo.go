// Package hostinfo reads the host's CPU, memory and load: from /proc on
// Linux, from sysctl and the base system's tools on macOS.
package hostinfo

import (
	"strconv"
	"strings"
)

// CPU describes the host's processor.
type CPU struct {
	Vendor string // GenuineIntel, AuthenticAMD
	Brand  string
	Model  int
	L3KB   int
}

// Memory is the host's RAM in bytes.
type Memory struct {
	Total     uint64
	Available uint64
}

func parseUint(s string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return n
}
