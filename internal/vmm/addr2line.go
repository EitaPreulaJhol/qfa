package vmm

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// runAddr2line runs addr2line on an object of a build, the addresses on its
// stdin. A host without it (macOS) uses the kernel build image's.
func (m *Manager) runAddr2line(ctx context.Context, obj, section string, addrs []uint64, flags ...string) (string, error) {
	name, args := "addr2line", flags
	if _, err := exec.LookPath(name); err != nil {
		if m.cfg.BuildImage == "" {
			return "", err
		}
		if _, derr := exec.LookPath("docker"); derr != nil {
			return "", fmt.Errorf("%w, nor is docker, to use the build image's", err)
		}
		name, args = "docker", append([]string{"run", "--rm", "-i", "--network=none", "--mount",
			"type=bind,readonly,source=" + filepath.Dir(obj) + ",target=/obj", m.cfg.BuildImage, "addr2line"}, flags...)
		obj = "/obj/" + filepath.Base(obj)
	}
	args = append(args, "-e", obj)
	if section != "" {
		args = append(args, "-j", section)
	}
	var in strings.Builder
	for _, a := range addrs {
		fmt.Fprintf(&in, "%#x\n", a)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		err = fmt.Errorf("%w: %s", err, lastLines(string(ee.Stderr), 3))
	}
	return string(out), err
}
