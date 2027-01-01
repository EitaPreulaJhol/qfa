package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/vmm"
)

func TestOrTask(t *testing.T) {
	m, err := vmm.New(vmm.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{mgr: m}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	none := 0

	// In time: the result, or the error.
	out, task, err := orTask(ctx, s, time.Now(), nil, "k", "", "fast", func(context.Context, *vmm.TaskRun) (lifecycleOut, error) {
		return lifecycleOut{OK: true, Message: "up"}, nil
	})
	if err != nil || task != nil || out.Message != "up" {
		t.Errorf("fast: %+v %+v %v", out, task, err)
	}
	if _, task, err = orTask(ctx, s, time.Now(), nil, "k", "", "bad", func(context.Context, *vmm.TaskRun) (int, error) {
		return 0, errors.New("no agent")
	}); err == nil || err.Error() != "no agent" || task != nil {
		t.Errorf("failed: %+v %v", task, err)
	}

	// Not in time: the task, which outlives the call and has the result. The
	// time the call took before counts.
	for name, c := range map[string]struct {
		start time.Time
		wait  *int
	}{"wait 0": {time.Now(), &none}, "late": {time.Now().Add(-time.Minute), nil}} {
		release := make(chan struct{})
		cctx, hangup := context.WithCancel(ctx)
		out, task, err := orTask(cctx, s, c.start, c.wait, "k", "", name, func(ctx context.Context, _ *vmm.TaskRun) (lifecycleOut, error) {
			select {
			case <-release:
				return lifecycleOut{Message: "up"}, nil
			case <-ctx.Done():
				return lifecycleOut{}, ctx.Err()
			}
		})
		hangup()
		if err != nil || task == nil || task.State != "running" || out.Message != "" {
			t.Fatalf("%s: %+v %+v %v", name, out, task, err)
		}
		close(release)
		task, err = m.TaskInfo(ctx, task.ID, 10*time.Second)
		if err != nil || task.State != "done" || task.Result.(lifecycleOut).Message != "up" {
			t.Errorf("%s, later: %+v %v", name, task, err)
		}
	}
}

// A win_vbs answer with only a task, or only a result, passes its tool's
// output schema.
func TestWinVBSOut(t *testing.T) {
	s := &Server{}
	s.srv = mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	type in struct {
		Late bool `json:"late"`
	}
	addTool(s, &mcp.Tool{Name: "x", Description: "x", OutputSchema: winVBSSchema()}, func(_ context.Context, _ *mcp.CallToolRequest, a in) (*mcp.CallToolResult, winVBSOut, error) {
		if a.Late {
			return nil, winVBSOut{Task: &vmm.Task{ID: "t1", State: "running"}}, nil
		}
		return nil, winVBSOut{VBSResult: &vmm.VBSResult{VBSStatus: vmm.VBSStatus{StatusText: "running", Available: []int{}, Required: []int{}, Services: []int{}}}}, nil
	})
	for args, want := range map[string]string{`{"late":true}`: `"task":{"id":"t1"`, `{"late":false}`: `"vbs":"running"`} {
		res, err := s.UI().Call(context.Background(), "x", json.RawMessage(args))
		if err != nil || res.IsError {
			t.Fatalf("%s: %v %+v", args, err, res)
		}
		b, _ := json.Marshal(res.StructuredContent)
		if !strings.Contains(string(b), want) || strings.Contains(string(b), `"vbs"`) == strings.Contains(string(b), `"task"`) {
			t.Errorf("%s: %s", args, b)
		}
	}
}
