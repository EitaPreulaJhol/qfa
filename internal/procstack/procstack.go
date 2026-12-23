// Package procstack has what proc_stacks' guest helpers report, and the
// unwinder of the Linux one.
package procstack

// Sample is every thread of a process at one moment.
type Sample struct {
	PID     int      `json:"pid"`
	Name    string   `json:"name"`
	Threads []Thread `json:"threads"`
	Modules []Module `json:"modules,omitempty"` // Windows: the host has the symbols
	Notes   []string `json:"notes,omitempty"`
}

// Thread is one thread.
type Thread struct {
	TID    int     `json:"tid"`
	Name   string  `json:"name,omitempty"`
	State  string  `json:"state"`
	Wait   string  `json:"wait,omitempty"`   // the system call or object it waits in
	Owner  int     `json:"owner,omitempty"`  // the thread that has the lock it waits for
	Runs   uint64  `json:"runs"`             // context switches before it was stopped
	After  uint64  `json:"after,omitempty"`  // and once it was back where it was: stopping it is a run, too
	Kernel []Frame `json:"kernel,omitempty"` // innermost first
	User   []Frame `json:"user,omitempty"`
	Note   string  `json:"note,omitempty"`
}

// Frame is a stack frame. Kernel frames have a function, an offset
// (+0x15/0xd1) and perhaps a module.
type Frame struct {
	PC     uint64 `json:"pc,omitempty"`
	Func   string `json:"func,omitempty"`
	Offset string `json:"offset,omitempty"`
	Module string `json:"module,omitempty"`
	Line   string `json:"line,omitempty"`
	Exact  bool   `json:"exact,omitempty"` // PC is the next instruction, not a return address
	Guess  bool   `json:"guess,omitempty"` // found without unwind tables
}

// Module is an image loaded in the process.
type Module struct {
	Base uint64 `json:"base"`
	Size uint64 `json:"size"`
	Path string `json:"path"`
	PDB  string `json:"pdb,omitempty"` // its path on a symbol server
	// Local is a file of that name next to the image, in the guest.
	Local     string `json:"local,omitempty"`
	LocalSize int64  `json:"local_size,omitempty"`
}
