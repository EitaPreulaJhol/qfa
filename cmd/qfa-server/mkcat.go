package main

import (
	"os"
	"path/filepath"

	"qfa/internal/linhelper"
)

// installTool puts qfa-linhelper in <root>/tools, where build containers can
// mount it (this process may itself be in a container, but <root> is a host
// directory).
func installTool(root string) (string, error) {
	dir := filepath.Join(root, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, "qfa-linhelper")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, linhelper.Exe, 0o755); err != nil {
		return "", err
	}
	return dst, os.Rename(tmp, dst)
}
