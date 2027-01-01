package mcpserver

import (
	"context"
	"errors"
	"time"

	"qfa/internal/vmm"
)

// MCP clients give up on a call after a while, many after 60 s, and a boot
// can take longer. Tools that wait for one do so in a task: the call answers
// with the result when it comes in time, else with the task.

// bootCallWait is how long such a call lasts by default, in seconds.
const bootCallWait = 45

// orTask runs fn as a task and waits for it until wait seconds (nil:
// bootCallWait) after start, when the call came in. It returns fn's result, or
// the task if that still runs.
func orTask[T any](ctx context.Context, s *Server, start time.Time, wait *int, kind, vm, title string, fn func(ctx context.Context, t *vmm.TaskRun) (T, error)) (T, *vmm.Task, error) {
	var out T
	secs := bootCallWait
	if wait != nil {
		secs = min(max(*wait, 0), 1800)
	}
	t := s.mgr.StartTask(ctx, kind, vm, title, func(ctx context.Context, t *vmm.TaskRun) (any, error) { return fn(ctx, t) })
	t, err := s.mgr.TaskInfo(ctx, t.ID, time.Duration(secs)*time.Second-time.Since(start))
	switch {
	case err != nil:
		return out, nil, err
	case t.Ended == nil:
		return out, t, nil
	case t.State != "done":
		return out, nil, errors.New(t.Error)
	}
	out, _ = t.Result.(T)
	return out, nil, nil
}

// bootTask waits for a VM that is booting (waitBoot) and completes out; it
// returns at once if w asks for nothing.
func (s *Server) bootTask(ctx context.Context, start time.Time, vm *vmm.VM, cursor int64, w bootWait, out lifecycleOut) (lifecycleOut, error) {
	if w.WaitFor == "" && !w.WaitAgent {
		return out, nil
	}
	res, t, err := orTask(ctx, s, start, w.Wait, "vm_boot", vm.ID, "Boot of "+vmLabel(vm), func(ctx context.Context, _ *vmm.TaskRun) (lifecycleOut, error) {
		out := out
		err := waitBoot(ctx, vm, cursor, w, &out)
		return out, err
	})
	if t != nil {
		out.Task = t
		out.Message += "; still booting: " + followTask
		return out, nil
	}
	return res, err
}

const followTask = "task_info task_id wait=45 waits for it and has the result"

func vmLabel(vm *vmm.VM) string {
	if vm.Name != "" {
		return vm.Name
	}
	return vm.ID
}
