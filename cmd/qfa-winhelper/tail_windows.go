package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"qfa/internal/tailout"
)

// "qfa-winhelper tail FILE -- COMMAND..." runs a command whose output can be
// read before it ends (guest_exec background=true). Programs parse their
// command lines each in its own way, cmd.exe above all: it gets the very
// text that came after "--".
func tailMain(args []string) int {
	line := windows.UTF16PtrToString(syscall.GetCommandLine())
	_, rest, ok := strings.Cut(line, " -- ")
	if len(args) < 3 || args[1] != "--" || !ok {
		fmt.Fprintln(os.Stderr, "usage: qfa-winhelper tail FILE -- COMMAND...")
		return 2
	}
	cmd := exec.Command(args[2])
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: rest}
	err := tailout.Run(cmd, args[0])
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 127
	}
	return 0
}
