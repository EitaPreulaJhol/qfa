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

// mkcatMain implements "qfa-linhelper mkcat -out x.cat [-osattr 2:10.0] files...",
// run inside the Windows build container to make a driver package's
// catalog (signed there with osslsigncode). It is here, and not in
// qfa-server, because the container is Linux whatever qfa-server runs on.
func mkcatMain(args []string) int {
	fs := flag.NewFlagSet("mkcat", flag.ContinueOnError)
	out := fs.String("out", "", "catalog to write")
	osattr := fs.String("osattr", "2:10.0", "OSAttr catalog attribute")
	if err := fs.Parse(args); err != nil || *out == "" || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: qfa-linhelper mkcat -out x.cat files...")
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
