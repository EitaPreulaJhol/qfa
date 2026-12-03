// Package winhelper embeds the Windows build of cmd/qfa-winhelper, which
// qfa-server copies into debugger VMs. `make winhelper` (and the Dockerfile)
// produce qfa-winhelper.exe before the server is built.
package winhelper

import _ "embed"

// Exe is the qfa-winhelper.exe binary.
//
//go:embed qfa-winhelper.exe
var Exe []byte
