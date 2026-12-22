package hostinfo

import (
	"encoding/binary"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// CPUs counts the host's logical CPUs.
func CPUs() int {
	n, _ := unix.SysctlUint32("hw.logicalcpu")
	return int(n)
}

// Processor reads the machdep.cpu sysctls (Intel Macs; Apple Silicon has a
// brand only).
func Processor() CPU {
	var c CPU
	c.Vendor, _ = unix.Sysctl("machdep.cpu.vendor")
	c.Brand, _ = unix.Sysctl("machdep.cpu.brand_string")
	if n, err := unix.SysctlUint32("machdep.cpu.model"); err == nil {
		c.Model = int(n)
	}
	if n, err := unix.SysctlUint64("hw.l3cachesize"); err == nil {
		c.L3KB = int(n >> 10)
	}
	return c
}

var vmStatRe = regexp.MustCompile(`(?m)^Pages (free|inactive|speculative|purgeable):\s+(\d+)`)

// Mem: available is what vm_stat counts as free or reclaimable at once.
func Mem() Memory {
	var m Memory
	m.Total, _ = unix.SysctlUint64("hw.memsize")
	out, err := exec.Command("/usr/bin/vm_stat").Output()
	if err != nil {
		return m
	}
	page := uint64(unix.Getpagesize())
	for _, x := range vmStatRe.FindAllStringSubmatch(string(out), -1) {
		m.Available += parseUint(x[2]) * page
	}
	m.Available = min(m.Available, m.Total)
	return m
}

// Load1 is the 1-minute load average (struct loadavg: three fixed-point
// uint32, padding, the scale as a long).
func Load1() float64 {
	b, err := unix.SysctlRaw("vm.loadavg")
	if err != nil || len(b) < 24 {
		return 0
	}
	scale := binary.LittleEndian.Uint64(b[16:])
	if scale == 0 {
		return 0
	}
	return float64(binary.LittleEndian.Uint32(b)) / float64(scale)
}

// CPUPercent is how busy the host's CPUs are (% of all of them): the sum of
// the processes' recent use, as ps reports it.
func CPUPercent() float64 {
	out, err := exec.Command("/bin/ps", "-A", "-o", "%cpu=").Output()
	n := CPUs()
	if err != nil || n == 0 {
		return 0
	}
	sum := 0.0
	for _, l := range strings.Fields(string(out)) {
		v, _ := strconv.ParseFloat(strings.ReplaceAll(l, ",", "."), 64)
		sum += v
	}
	return min(sum/float64(n), 100)
}
