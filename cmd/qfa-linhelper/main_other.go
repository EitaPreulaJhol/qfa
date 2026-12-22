//go:build !linux || !amd64

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "qfa-linhelper only runs on x86-64 Linux")
	os.Exit(1)
}
