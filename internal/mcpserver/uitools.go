package mcpserver

import (
	"context"
	"encoding/json"
	"qfa/internal/auth"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// UISession is the activity and audit session name of tool calls made
// from the web UI.
const UISession = "web-ui"

// UITools calls the MCP tools in process, for the web UI: one client session
// over an in-memory transport, so a call from the UI goes through the same
// handlers, limits, activity feed and audit log as an agent's.
type UITools struct {
	s    *Server
	mu   sync.Mutex
	cs   *mcp.ClientSession
	tool []*mcp.Tool
}

// UI returns the web UI's way into the tools.
func (s *Server) UI() *UITools { return &UITools{s: s} }

func (u *UITools) session(ctx context.Context) (*mcp.ClientSession, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cs != nil {
		return u.cs, nil
	}
	st, ct := mcp.NewInMemoryTransports()
	// The session lives as long as the server: not tied to the request
	// that happened to open it.
	bg := context.WithoutCancel(ctx)
	ss, err := u.s.srv.Connect(bg, st, nil)
	if err != nil {
		return nil, err
	}
	u.s.uiSession.Store(ss)
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "qfa-web-ui", Version: Version}, nil).Connect(bg, ct, nil)
	if err != nil {
		_ = ss.Close()
		return nil, err
	}
	u.cs = cs
	return cs, nil
}

// List returns the tools with their input schemas.
func (u *UITools) List(ctx context.Context) ([]*mcp.Tool, error) {
	u.mu.Lock()
	cached := u.tool
	u.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	cs, err := u.session(ctx)
	if err != nil {
		return nil, err
	}
	var list []*mcp.Tool
	for t, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	u.mu.Lock()
	u.tool = list
	u.mu.Unlock()
	return list, nil
}

// Call runs one tool with JSON arguments.
func (u *UITools) Call(ctx context.Context, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	cs, err := u.session(ctx)
	if err != nil {
		return nil, err
	}
	var a any = map[string]any{}
	if len(args) > 0 && string(args) != "null" {
		a = args
	}
	p := &mcp.CallToolParams{Name: name, Arguments: a}
	// The signed-in user (webui puts it in ctx): the tools check its role.
	if id := auth.From(ctx); id != nil {
		p.Meta = mcp.Meta{UIUserMeta: map[string]any{"user": id.User, "role": string(id.Role), "all_vms": id.AllVMs}}
	}
	return cs.CallTool(ctx, p)
}
