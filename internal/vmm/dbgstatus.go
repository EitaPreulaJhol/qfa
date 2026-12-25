package vmm

import (
	"regexp"
	"time"

	"qfa/internal/serial"
)

// DebuggerStatus is the gdb or cdb session of a VM (kd's: KDStatus).
type DebuggerStatus struct {
	Debugger string `json:"debugger"` // gdb | cdb
	// Target: the whole guest, or a process of it (dbg_user), whose stops
	// leave the rest of the guest running.
	Target     string           `json:"target"` // guest | process
	Process    *DebuggedProcess `json:"process,omitempty"`
	State      string           `json:"state"` // running | stopped | busy (a command runs)
	Stop       *StopInfo        `json:"stop,omitempty"`
	AttachedAt time.Time        `json:"attached_at"`
}

// DebuggerStatus describes the VM's gdb or cdb session; nil: none.
func (vm *VM) DebuggerStatus() *DebuggerStatus {
	if dbg, err := vm.debugger(); err == nil {
		st := &DebuggerStatus{Debugger: "gdb", Target: "guest", Process: dbg.Process, State: state(dbg), AttachedAt: dbg.AttachedAt}
		if dbg.Process != nil {
			st.Target = "process"
		}
		if st.State == "stopped" {
			if r := dbg.s.LastStop(); r != nil {
				st.Stop = stopFrom(r)
			}
		}
		return st
	}
	c := vm.cdbSession()
	if c == nil {
		return nil
	}
	st := &DebuggerStatus{Debugger: "cdb", Target: "process", Process: c.Process, State: "busy", AttachedAt: c.AttachedAt}
	if c.mu.TryLock() {
		defer c.mu.Unlock()
		switch {
		case c.stopped || atPrompt(c.con, c.cursor, cdbPromptRe):
			st.State = "stopped"
		case c.resumed:
			st.State = "running"
		}
	}
	return st
}

// atPrompt reports whether a debugger's console ends, after cursor, with its
// prompt: it stopped since the last command, and no command has read that yet.
func atPrompt(con *serial.Console, cursor int64, prompt *regexp.Regexp) bool {
	if con == nil {
		return false
	}
	b, _, _, _ := con.Read(max(cursor, con.End()-256), 512)
	return prompt.MatchString(serial.Clean(string(b)))
}

// haltedBy says which debugger holds the whole guest halted, and how to let
// it go on; "": none does.
func (s *Status) haltedBy() string {
	switch {
	case s.Debugger != nil && s.Debugger.Target == "guest" && s.Debugger.State == "stopped":
		return "gdb: dbg_continue or dbg_detach lets the guest run"
	case s.HypervisorKD != nil && s.HypervisorKD.State == "broken":
		return "kd, in the hypervisor: kd_command g or kd_detach lets the guest run"
	case s.KD != nil && s.KD.State == "broken" && s.KD.Transport != "dump":
		return "kd: kd_command g or kd_detach lets the guest run"
	}
	return ""
}
