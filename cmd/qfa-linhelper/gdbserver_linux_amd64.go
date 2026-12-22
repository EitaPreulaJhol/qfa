package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// gdbserverMain runs gdbserver with args, talking over the virtio-serial
// port of that name. gdbserver could open the port itself, but the kernel
// takes at most 32 KiB per write there and gdbserver, whose packets may be
// larger, gives up on a short write. What gdbserver and the program it
// starts print goes to the file log.
func gdbserverMain(port, log string, args []string) error {
	if err := os.MkdirAll(filepath.Dir(log), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	dev, err := openPort(port)
	if err != nil {
		fmt.Fprintln(out, err)
		return err
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	mine, its := os.NewFile(uintptr(pair[0]), "relay"), os.NewFile(uintptr(pair[1]), "gdbserver")
	cmd := exec.Command("gdbserver", append([]string{"--once", "--no-startup-with-shell", "-"}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = its, its, out
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(out, err)
		return err
	}
	its.Close()
	go func() {
		_, _ = io.Copy(mine, dev)
		// gdb is gone: gdbserver detaches and ends.
		_ = syscall.Shutdown(pair[0], syscall.SHUT_RDWR)
	}()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_, _ = io.Copy(dev, mine)
	}()
	err = cmd.Wait()
	select { // its last words
	case <-sent:
	case <-time.After(time.Second):
	}
	return err
}

// openPort opens a virtio-serial port, which may have just been plugged in.
func openPort(name string) (*os.File, error) {
	for range 100 {
		dirs, _ := filepath.Glob("/sys/class/virtio-ports/*")
		for _, d := range dirs {
			if b, err := os.ReadFile(d + "/name"); err == nil && strings.TrimSpace(string(b)) == name {
				if f, err := os.OpenFile("/dev/"+filepath.Base(d), os.O_RDWR, 0); err == nil {
					return f, nil
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("the guest does not see the port %s (virtio_console driver)", name)
}
