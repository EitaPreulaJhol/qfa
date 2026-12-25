package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"unsafe"

	"qfa/internal/tailout"
)

// "qfa-linhelper tail FILE -- COMMAND..." runs a command whose output can be
// read before it ends (guest_exec background=true). It ends as the command
// does.
func tailMain(file string, args []string) error {
	// What stops the command is sent to the group: the command ends by it,
	// and what it wrote still has to be passed on.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	err := tailout.Run(exec.Command(args[0], args[1:]...), file)
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(127) // as sh does for what it cannot start
	}
	if err == nil {
		return nil
	}
	if s, ok := ee.Sys().(syscall.WaitStatus); ok && s.Signaled() {
		// Go's own handlers would print a trace instead.
		var dfl [4]uint64 // struct sigaction: SIG_DFL
		_, _, _ = syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(s.Signal()), uintptr(unsafe.Pointer(&dfl)), 0, 8, 0, 0)
		_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{})
		_ = syscall.Kill(os.Getpid(), s.Signal())
		select {}
	}
	os.Exit(ee.ExitCode())
	return nil
}
