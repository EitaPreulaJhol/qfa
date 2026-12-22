package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"qfa/internal/memscan"
)

// memsearchMain searches the memory of a process, which runs on meanwhile.
func memsearchMain(pidArg, name, spec string) error {
	pid, _ := strconv.Atoi(pidArg)
	if name != "" {
		var err error
		if pid, err = findProcess(name); err != nil {
			return err
		}
	}
	var sp memscan.Spec
	if err := json.Unmarshal([]byte(spec), &sp); err != nil {
		return err
	}
	s, err := memscan.New(sp)
	if err != nil {
		return err
	}
	maps, err := mappings(pid)
	if err != nil {
		return fmt.Errorf("no process %d", pid)
	}
	if len(maps) == 0 {
		return fmt.Errorf("process %d has no memory (a kernel thread or a zombie)", pid)
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return err
	}
	defer mem.Close()
	buf := make([]byte, 256*page)
	i := 0
	for _, seg := range segments(pid, maps, false) {
		for i < len(maps)-1 && maps[i].end <= seg.start {
			i++
		}
		s.Flush() // hits name one mapping
		s.Region = maps[i].perms + " " + maps[i].path
		for at := uint64(0); at < seg.size; {
			b := buf[:min(uint64(len(buf)), seg.size-at)]
			if _, err := mem.ReadAt(b, int64(seg.start+at)); err == nil {
				s.Feed(seg.start+at, b)
			} else { // some page cannot be read: the rest can
				for p := 0; p < len(b); p += page {
					if _, err := mem.ReadAt(b[p:p+page], int64(seg.start+at)+int64(p)); err == nil {
						s.Feed(seg.start+at+uint64(p), b[p:p+page])
					}
				}
			}
			at += uint64(len(b))
		}
	}
	s.Flush()
	s.PID, s.Name = pid, comm(pid)
	return json.NewEncoder(os.Stdout).Encode(s.Result)
}
