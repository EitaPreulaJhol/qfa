// Package linhelper embeds the Linux build of cmd/qfa-linhelper, which
// qfa-server copies into Linux VMs. `make helpers` (and the Dockerfile)
// produce it before the server is built.
package linhelper

import _ "embed"

// Exe is the static x86-64 qfa-linhelper binary.
//
//go:embed qfa-linhelper
var Exe []byte
