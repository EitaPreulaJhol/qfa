package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"qfa/internal/wincat"
)

// mkcatMain implements "qfa-server mkcat -out x.cat [-osattr 2:10.0] files...",
// run inside the Windows build container to make a driver package's
// catalog (signed there with osslsigncode). "qfa-server pehash file" prints
// a PE image's SHA-256 Authenticode hash.
func mkcatMain(args []string) int {
	fs := flag.NewFlagSet("mkcat", flag.ContinueOnError)
	out := fs.String("out", "", "catalog to write")
	osattr := fs.String("osattr", "2:10.0", "OSAttr catalog attribute")
	if err := fs.Parse(args); err != nil || *out == "" || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: qfa-server mkcat -out x.cat files...")
		return 2
	}
	var files []wincat.File
	for _, p := range fs.Args() {
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		files = append(files, wincat.File{Name: filepath.Base(p), Data: b})
		h, pe := wincat.Hash(b, sha256.New)
		fmt.Printf("%s %s pe=%v\n", hex.EncodeToString(h), filepath.Base(p), pe)
	}
	cat, err := wincat.Build(files, map[string]string{"OSAttr": *osattr}, time.Now())
	if err == nil {
		err = os.WriteFile(*out, cat, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func pehashMain(args []string) int {
	if len(args) != 1 {
		return 2
	}
	b, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	h, err := wincat.AuthenticodeHash(b, sha256.New())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(hex.EncodeToString(h))
	return 0
}

// installTool copies this binary to <root>/tools/qfa-server, where build
// containers can mount it (they see host paths, not this container's).
func installTool(root string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(self)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, "tools")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, "qfa-server")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	return dst, os.Rename(tmp, dst)
}
