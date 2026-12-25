// Command qfa-linhelper runs in Linux guests (proc_dump, fuzz_run, dbg_user,
// mem_search, ioctl_send, proc_stacks, module_dump, bpf_run), needing nothing from them:
//
//	qfa-linhelper dump -pid N | -name NAME -out FILE [-mini]
//	qfa-linhelper core DIR PID NAME < core   (kernel.core_pattern's handler)
//	qfa-linhelper fuzz DIR                   (fuzz_run)
//	qfa-linhelper gdbserver PORT LOG ARG...  (dbg_user)
//	qfa-linhelper memsearch PID SPEC [NAME]  (mem_search)
//	qfa-linhelper ioctl < SPEC               (ioctl_send)
//	qfa-linhelper stacks PID LIMIT [NAME]    (proc_stacks)
//	qfa-linhelper module PID OUT WHAT [NAME] (module_dump)
//	qfa-linhelper kmodule MODULE FILE OUT    (module_dump)
//	qfa-linhelper bpf < SPEC                 (bpf_run)
//	qfa-linhelper tail FILE -- COMMAND...    (guest_exec in the background)
//
// and in the containers that build Windows drivers:
//
//	qfa-linhelper mkcat -out X.cat FILE...
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "dump":
		err = dumpMain(os.Args[2:])
	case len(os.Args) == 5 && os.Args[1] == "core":
		err = coreMain(os.Args[2], os.Args[3], os.Args[4])
	case len(os.Args) == 3 && os.Args[1] == "fuzz":
		err = fuzzMain(os.Args[2])
	case len(os.Args) > 4 && os.Args[1] == "gdbserver":
		err = gdbserverMain(os.Args[2], os.Args[3], os.Args[4:])
	case len(os.Args) > 3 && os.Args[1] == "memsearch":
		err = memsearchMain(os.Args[2], strings.Join(os.Args[4:], " "), os.Args[3])
	case len(os.Args) > 4 && os.Args[1] == "module":
		err = moduleMain(os.Args[2], os.Args[3], os.Args[4], strings.Join(os.Args[5:], " "))
	case len(os.Args) == 5 && os.Args[1] == "kmodule":
		err = kmoduleMain(os.Args[2], os.Args[3], os.Args[4])
	case len(os.Args) > 3 && os.Args[1] == "stacks":
		err = stacksMain(os.Args[2], os.Args[3], strings.Join(os.Args[4:], " "))
	case len(os.Args) == 2 && os.Args[1] == "ioctl":
		err = ioctlMain()
	case len(os.Args) == 2 && os.Args[1] == "ioctl-run":
		err = ioctlRun()
	case len(os.Args) > 4 && os.Args[1] == "tail" && os.Args[3] == "--":
		err = tailMain(os.Args[2], os.Args[4:])
	case len(os.Args) == 2 && os.Args[1] == "bpf":
		err = bpfMain()
	case len(os.Args) > 1 && os.Args[1] == "mkcat":
		os.Exit(mkcatMain(os.Args[2:]))
	case len(os.Args) == 4 && os.Args[1] == "cover":
		err = coverMain(os.Args[2], os.Args[3])
	case len(os.Args) > 3 && os.Args[1] == "kcov-exec":
		err = kcovExec(os.Args[2], os.Args[3:])
	default:
		err = errors.New("usage: qfa-linhelper dump -pid N | -name NAME -out FILE [-mini]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const coresKept = 10

// coreMain keeps the core the kernel pipes in. The process chose its name.
func coreMain(dir, pid, name string) error {
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, name)
	if _, err := strconv.Atoi(pid); err != nil {
		return err
	}
	// Keep the newest: a crash loop must not fill the disk.
	old, _ := filepath.Glob(filepath.Join(dir, "*.core"))
	sort.Slice(old, func(i, j int) bool { return mtime(old[i]) < mtime(old[j]) })
	for len(old) >= coresKept {
		_ = os.Remove(old[0])
		old = old[1:]
	}
	file := filepath.Join(dir, name+"-"+pid+".core")
	f, err := os.OpenFile(file+".part", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, os.Stdin)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(file + ".part")
		return err
	}
	return os.Rename(file+".part", file)
}

func mtime(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.ModTime().UnixNano()
}

func dumpMain(args []string) error {
	fs := flag.NewFlagSet("dump", flag.ContinueOnError)
	pid := fs.Int("pid", 0, "process id")
	name := fs.String("name", "", "process name, when only one has it")
	out := fs.String("out", "", "core file to write")
	mini := fs.Bool("mini", false, "leave out read-only file contents")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*pid == 0) == (*name == "") || *out == "" {
		return errors.New("give -out and one of -pid and -name")
	}
	if *name != "" {
		p, err := findProcess(*name)
		if err != nil {
			return err
		}
		*pid = p
	}
	r, err := dumpProcess(*pid, *out, *mini)
	if err != nil {
		_ = os.Remove(*out)
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}

func comm(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

func findProcess(name string) (int, error) {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	var found []int
	for _, d := range dirs {
		pid, _ := strconv.Atoi(filepath.Base(d))
		exe, _ := os.Readlink(d + "/exe")
		exe = strings.TrimSuffix(filepath.Base(exe), " (deleted)")
		if pid != 0 && pid != os.Getpid() && (exe == name || comm(pid) == name) {
			found = append(found, pid)
		}
	}
	switch len(found) {
	case 0:
		return 0, fmt.Errorf("no process named %q", name)
	case 1:
		return found[0], nil
	}
	return 0, fmt.Errorf("%d processes are named %q: give one of the PIDs %v", len(found), name, found)
}
