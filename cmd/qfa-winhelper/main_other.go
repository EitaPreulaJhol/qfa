//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "qfa-winhelper only runs on Windows")
	os.Exit(1)
}
