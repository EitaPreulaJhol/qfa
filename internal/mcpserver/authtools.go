package mcpserver

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"qfa/internal/auth"
)

// Users and API tokens (access control on: QFA_AUTH=users).

type userManageIn struct {
	Action   string `json:"action" jsonschema:"list, add, update, delete, token_create or token_delete"`
	Name     string `json:"name,omitempty" jsonschema:"the user"`
	Role     string `json:"role,omitempty" jsonschema:"add, update: admin, operator or viewer; token_create: the token's role (at most the user's; default the user's)"`
	Password string `json:"password,omitempty" jsonschema:"add, update: the password (at least 8 characters)"`
	Disabled *bool  `json:"disabled,omitempty" jsonschema:"update: a disabled user cannot sign in, its tokens stop working"`
	AllVMs   *bool  `json:"all_vms,omitempty" jsonschema:"add, update: the user works on every VM (within its role), not only on its own and those shared with it (vm_access)"`
	Token    string `json:"token,omitempty" jsonschema:"token_create: the token's name; token_delete: its id"`
	TTL      string `json:"ttl,omitempty" jsonschema:"token_create: lifetime, e.g. 30d (default: none)"`
}

type accountIn struct {
	Action      string `json:"action,omitempty" jsonschema:"info (default), password, token_create or token_delete"`
	OldPassword string `json:"old_password,omitempty" jsonschema:"password: the current password"`
	Password    string `json:"password,omitempty" jsonschema:"password: the new one (at least 8 characters)"`
	Token       string `json:"token,omitempty" jsonschema:"token_create: a name for it; token_delete: its id"`
	Role        string `json:"role,omitempty" jsonschema:"token_create: the token's role, at most yours (default yours)"`
	TTL         string `json:"ttl,omitempty" jsonschema:"token_create: lifetime, e.g. 30d (default: none)"`
}

type userOut struct {
	Enabled bool            `json:"access_control"`
	Users   []auth.UserInfo `json:"users,omitempty"`
	User    *auth.UserInfo  `json:"user,omitempty"`
	Me      *auth.Identity  `json:"me,omitempty"`
	// Secret: a new token, shown once: MCP clients send it as
	// "Authorization: Bearer <secret>" (qfa's CLI: QFA_TOKEN).
	Secret  string `json:"secret,omitempty"`
	TokenID string `json:"token_id,omitempty"`
	OK      bool   `json:"ok"`
}

func ttlOf(s string) (time.Duration, error) {
	if s == "" || s == "none" {
		return 0, nil
	}
	d, err := parseTTL(s)
	if err != nil || d <= 0 {
		return 0, errors.New("ttl: e.g. 30d, 12h")
	}
	return d, nil
}

func (s *Server) registerAuthTools() {
	addTool(s, &mcp.Tool{Name: "user_manage", Description: "Admins: qfa's users and their API tokens (access control on: QFA_AUTH=users). Roles: admin (everything), operator (every tool but this one), viewer (read-only tools). Operators and viewers work on the VMs they made and those shared with them (vm_access), or on every VM with all_vms. list; add name role password; update name role/password/disabled; delete name; token_create name token (its name) role ttl: the secret is shown once; token_delete name token (its id). The last admin cannot be removed or demoted.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true)}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in userManageIn) (*mcp.CallToolResult, userOut, error) {
			out := userOut{Enabled: s.Auth.Enabled()}
			if !out.Enabled {
				return nil, out, errors.New("access control is off: start qfa-server with QFA_AUTH=users")
			}
			var err error
			switch in.Action {
			case "list":
				out.Users = s.Auth.Users()
			case "add":
				if err = s.Auth.AddUser(in.Name, auth.Role(in.Role), in.Password); err == nil && in.AllVMs != nil {
					err = s.Auth.SetAllVMs(in.Name, *in.AllVMs)
				}
				if err == nil {
					out.User, err = s.Auth.User(in.Name)
				}
			case "update":
				var role *auth.Role
				var pw *string
				if in.Role != "" {
					r := auth.Role(in.Role)
					role = &r
				}
				if in.Password != "" {
					pw = &in.Password
				}
				if err = s.Auth.Update(in.Name, role, pw, in.Disabled); err == nil && in.AllVMs != nil {
					err = s.Auth.SetAllVMs(in.Name, *in.AllVMs)
				}
				if err == nil {
					out.User, err = s.Auth.User(in.Name)
				}
			case "delete":
				if me := auth.From(ctx); me != nil && me.User == in.Name {
					err = errors.New("you cannot delete yourself")
				} else {
					err = s.Auth.DeleteUser(in.Name)
				}
			case "token_create":
				var ttl time.Duration
				if ttl, err = ttlOf(in.TTL); err == nil {
					var ti *auth.TokenInfo
					if out.Secret, ti, err = s.Auth.CreateToken(in.Name, in.Token, auth.Role(in.Role), ttl); err == nil {
						out.TokenID = ti.ID
					}
				}
			case "token_delete":
				err = s.Auth.DeleteToken(in.Name, in.Token)
			default:
				err = errors.New("action: list, add, update, delete, token_create or token_delete")
			}
			out.OK = err == nil
			return nil, out, err
		})
	addTool(s, &mcp.Tool{Name: "account", Description: "Your own account (access control on): info (who you are, your role and tokens), password (old_password, password), token_create (token: a name; role at most yours; ttl): an API token for an MCP client, shown once; token_delete (token: its id).",
		Annotations: &mcp.ToolAnnotations{}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in accountIn) (*mcp.CallToolResult, userOut, error) {
			out := userOut{Enabled: s.Auth.Enabled()}
			me := auth.From(ctx)
			if !out.Enabled || me == nil {
				return nil, out, nil
			}
			out.Me = me
			if me.Via == "master" || me.Via == "stdio" {
				if in.Action != "" && in.Action != "info" {
					return nil, out, errors.New("QFA_TOKEN and stdio are no account: sign in as a user")
				}
				out.OK = true
				return nil, out, nil
			}
			var err error
			switch in.Action {
			case "", "info":
			case "password":
				err = s.Auth.ChangeOwnPassword(me.User, in.OldPassword, in.Password)
			case "token_create":
				role := auth.Role(in.Role)
				if role == "" {
					role = me.Role
				}
				if !me.Role.AtLeast(role) {
					err = errors.New("a token's role is at most yours")
					break
				}
				var ttl time.Duration
				if ttl, err = ttlOf(in.TTL); err == nil {
					var ti *auth.TokenInfo
					if out.Secret, ti, err = s.Auth.CreateToken(me.User, in.Token, role, ttl); err == nil {
						out.TokenID = ti.ID
					}
				}
			case "token_delete":
				err = s.Auth.DeleteToken(me.User, in.Token)
			default:
				err = errors.New("action: info, password, token_create or token_delete")
			}
			if err == nil {
				out.User, err = s.Auth.User(me.User)
			}
			out.OK = err == nil
			return nil, out, err
		})
}
