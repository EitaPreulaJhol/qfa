package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

	"qfa/internal/activity"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestUITools(t *testing.T) {
	s := &Server{Activity: activity.New(10)}
	s.srv = mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	type in struct {
		VMID string `json:"vm_id"`
		N    int    `json:"n,omitempty"`
	}
	type out struct {
		Double int `json:"double"`
	}
	addTool(s, &mcp.Tool{Name: "twice", Description: "Doubles n."}, func(_ context.Context, _ *mcp.CallToolRequest, a in) (*mcp.CallToolResult, out, error) {
		return nil, out{Double: 2 * a.N}, nil
	})
	ui := s.UI()
	ctx := context.Background()
	list, err := ui.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "twice" {
		t.Fatalf("list: %v %+v", err, list)
	}
	res, err := ui.Call(ctx, "twice", json.RawMessage(`{"vm_id":"abc","n":21}`))
	if err != nil || res.IsError {
		t.Fatalf("call: %v %+v", err, res)
	}
	b, _ := json.Marshal(res.StructuredContent)
	if string(b) != `{"double":42}` {
		t.Errorf("result %s", b)
	}
	calls := s.Activity.Recent(10)
	if len(calls) != 1 || calls[0].Session != UISession || calls[0].VMID != "abc" {
		t.Errorf("activity: %+v", calls)
	}
	if res, err := ui.Call(ctx, "twice", json.RawMessage(`{"vm_id":"abc","n":"x"}`)); err == nil && !res.IsError {
		t.Errorf("bad arguments accepted: %+v", res)
	}
}
