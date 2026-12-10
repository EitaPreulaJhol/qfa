// Package auth is qfa's optional users and access control (QFA_AUTH=users):
// users with a role, password logins for the web UI (sessions), API tokens
// for MCP clients, and which tools each role may call.
//
//   - admin: everything, users and tokens included.
//   - operator: every tool but the administration ones.
//   - viewer: read-only tools (those annotated readOnlyHint).
//
// Users and tokens are kept in QFA_ROOT/auth/users.json (passwords as
// PBKDF2-SHA256, tokens as SHA-256: the secrets themselves are not
// stored). Sessions are kept in sessions.json beside it, by their hash, so
// a restart signs no one out.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Role is what a user may do.
type Role string

const (
	Admin    Role = "admin"
	Operator Role = "operator"
	Viewer   Role = "viewer"
)

func (r Role) rank() int {
	switch r {
	case Admin:
		return 3
	case Operator:
		return 2
	case Viewer:
		return 1
	}
	return 0
}

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return r.rank() > 0 }

// AtLeast reports whether r may do what min may.
func (r Role) AtLeast(min Role) bool { return r.rank() >= min.rank() }

// AdminTools are the tools only admins may call.
var AdminTools = map[string]bool{"user_manage": true}

// Allowed reports whether a role may call a tool.
func Allowed(r Role, tool string, readOnly bool) bool {
	switch {
	case r == Admin:
		return true
	case AdminTools[tool]:
		return false
	case r == Operator:
		return true
	case r == Viewer:
		return readOnly || tool == "account"
	}
	return false
}

// Identity is who makes a request.
type Identity struct {
	User string `json:"user"`
	Role Role   `json:"role"`
	// Via: session (web UI login), token (an API token), master (QFA_TOKEN)
	// or none (access control is off).
	Via   string `json:"via"`
	Token string `json:"token,omitempty"` // the API token's id
	// AllVMs: the user works on every VM (within the role), not only on
	// the VMs it owns or that are shared with it.
	AllVMs bool `json:"all_vms,omitempty"`
}

// Everything reports whether the identity sees and acts on every VM.
func (id *Identity) Everything() bool {
	return id == nil || id.Role == Admin || id.AllVMs
}

// VMRole is what the identity may do on a VM with this owner and these
// shares (user: operator or viewer): its own role on what it owns or on
// every VM (admins, all_vms), at most the share's on a shared VM, none
// otherwise. A nil identity (access control off) may do everything.
func (id *Identity) VMRole(owner string, shares map[string]string) Role {
	switch {
	case id == nil:
		return Admin
	case id.Everything(), owner != "" && owner == id.User:
		return id.Role
	}
	if r := Role(shares[id.User]); r.Valid() {
		if id.Role.AtLeast(r) {
			return r
		}
		return id.Role
	}
	return ""
}

// Token is an API token (its secret is shown once, when created).
type Token struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     Role       `json:"role"` // at most the user's
	Hash     string     `json:"hash"`
	Created  time.Time  `json:"created"`
	Expires  *time.Time `json:"expires,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

// User is an account.
type User struct {
	Name      string     `json:"name"`
	Role      Role       `json:"role"`
	Password  string     `json:"password"` // pbkdf2-sha256$<iterations>$<salt>$<hash>
	Disabled  bool       `json:"disabled,omitempty"`
	AllVMs    bool       `json:"all_vms,omitempty"`
	Created   time.Time  `json:"created"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	Tokens    []Token    `json:"tokens,omitempty"`
}

// UserInfo is a user without secrets.
type UserInfo struct {
	Name      string      `json:"name"`
	Role      Role        `json:"role"`
	Disabled  bool        `json:"disabled,omitempty"`
	AllVMs    bool        `json:"all_vms,omitempty"`
	Created   time.Time   `json:"created"`
	LastLogin *time.Time  `json:"last_login,omitempty"`
	Tokens    []TokenInfo `json:"tokens"`
}

// TokenInfo is a token without its hash.
type TokenInfo struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Role     Role       `json:"role"`
	Created  time.Time  `json:"created"`
	Expires  *time.Time `json:"expires,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

type session struct {
	id      Identity
	created time.Time
	seen    time.Time
}

// savedSession is a session on disk (keyed by its secret's hash).
type savedSession struct {
	User    string    `json:"user"`
	Created time.Time `json:"created"`
	Seen    time.Time `json:"seen"`
}

type failures struct {
	n     int
	until time.Time
}

// Store holds the users and sessions.
type Store struct {
	path    string
	master  string
	enabled bool
	log     *slog.Logger

	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]*session
	failed   map[string]*failures
	saveUsed time.Time
	saveSeen time.Time
}

const (
	pbkdfIter      = 600_000
	sessionIdle    = 12 * time.Hour
	sessionMax     = 7 * 24 * time.Hour
	minPassword    = 8
	tokenPrefix    = "qfa_"
	maxTokensPer   = 20
	InitialPwdFile = "initial-admin-password"
)

var (
	nameRe      = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	tokenNameRe = regexp.MustCompile(`^[\pL\pN ._-]{1,64}$`)
	// ErrDenied: the identity may not do that.
	ErrDenied = errors.New("permission denied")
)

// Open loads the users of root/auth. enabled: QFA_AUTH=users; master:
// QFA_TOKEN (an admin's token, also with users on). With access control on
// and no users, it creates "admin" with adminPassword (random if empty,
// written to root/auth/initial-admin-password).
func Open(root string, enabled bool, master, adminPassword string, log *slog.Logger) (*Store, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Store{path: filepath.Join(root, "auth", "users.json"), master: master, enabled: enabled, log: log,
		users: map[string]*User{}, sessions: map[string]*session{}, failed: map[string]*failures{}}
	if !enabled {
		return s, nil
	}
	// The files are 0600; the directory stays listable (tools that walk
	// QFA_ROOT, such as go vet ./... when it sits in a checkout).
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		var list []*User
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("auth: %s: %w", s.path, err)
		}
		for _, u := range list {
			s.users[u.Name] = u
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	s.loadSessions()
	if len(s.users) == 0 {
		pw, generated := adminPassword, false
		if pw == "" {
			pw, generated = randomString(18), true
		}
		if err := s.AddUser("admin", Admin, pw); err != nil {
			return nil, fmt.Errorf("auth: first admin: %w", err)
		}
		if generated {
			f := filepath.Join(filepath.Dir(s.path), InitialPwdFile)
			if err := os.WriteFile(f, []byte(pw+"\n"), 0o600); err != nil {
				return nil, err
			}
			log.Warn("auth: created user admin; its password is in "+f+" (change it, then delete the file)", "user", "admin")
		} else {
			log.Info("auth: created user admin with QFA_ADMIN_PASSWORD")
		}
	}
	return s, nil
}

// Enabled reports whether users and roles are on.
func (s *Store) Enabled() bool { return s != nil && s.enabled }

// Master reports whether a token is QFA_TOKEN.
func (s *Store) Master(tok string) bool {
	return s != nil && s.master != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.master)) == 1
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	k, _ := pbkdf2.Key(sha256.New, pw, salt, pbkdfIter, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdfIter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func checkPassword(stored, pw string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < 1 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(f[2])
	want, err2 := base64.RawStdEncoding.DecodeString(f[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && hmac.Equal(got, want)
}

// dummy keeps a login for an unknown user as slow as for a known one.
var dummy = hashPassword(randomString(12))

func hashToken(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// save writes the users (the caller holds mu).
func (s *Store) save() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func checkPasswordRules(pw string) error {
	if len(pw) < minPassword || len(pw) > 256 {
		return fmt.Errorf("a password has %d to 256 characters", minPassword)
	}
	return nil
}

// ---------------------------------------------------------------- web UI sessions

func (s *Store) sessionsPath() string { return filepath.Join(filepath.Dir(s.path), "sessions.json") }

// loadSessions reads the sessions that have not expired.
func (s *Store) loadSessions() {
	b, err := os.ReadFile(s.sessionsPath())
	if err != nil {
		return
	}
	var saved map[string]savedSession
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	now := time.Now()
	for k, v := range saved {
		u := s.users[v.User]
		if u == nil || u.Disabled || now.Sub(v.Seen) > sessionIdle || now.Sub(v.Created) > sessionMax {
			continue
		}
		s.sessions[k] = &session{id: Identity{User: u.Name, Role: u.Role, Via: "session"}, created: v.Created, seen: v.Seen}
	}
}

// saveSessions writes the sessions (the caller holds mu).
func (s *Store) saveSessions() {
	saved := make(map[string]savedSession, len(s.sessions))
	for k, se := range s.sessions {
		saved[k] = savedSession{User: se.id.User, Created: se.created, Seen: se.seen}
	}
	b, err := json.Marshal(saved)
	if err != nil {
		return
	}
	tmp := s.sessionsPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, s.sessionsPath())
	}
	s.saveSeen = time.Now()
}

// Login checks a user's password and starts a session; it returns the
// session's secret (the cookie's value). Repeated failures for a user or
// an address lock them out for a while.
func (s *Store) Login(name, password, addr string) (string, *Identity, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	s.mu.Lock()
	now := time.Now()
	for _, k := range []string{"u:" + name, "a:" + addr} {
		if f := s.failed[k]; f != nil && now.Before(f.until) {
			s.mu.Unlock()
			return "", nil, fmt.Errorf("too many failed sign-ins: try again in %s", f.until.Sub(now).Round(time.Second))
		}
	}
	u := s.users[name]
	stored := dummy
	if u != nil {
		stored = u.Password
	}
	s.mu.Unlock()
	ok := checkPassword(stored, password) && u != nil && !u.Disabled
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		for _, k := range []string{"u:" + name, "a:" + addr} {
			f := s.failed[k]
			if f == nil {
				f = &failures{}
				s.failed[k] = f
			}
			f.n++
			if f.n >= 5 {
				f.until = now.Add(min(time.Duration(1<<min(f.n-5, 10))*15*time.Second, time.Hour))
			}
		}
		return "", nil, errors.New("wrong user name or password")
	}
	delete(s.failed, "u:"+name)
	delete(s.failed, "a:"+addr)
	t := now.UTC()
	u.LastLogin = &t
	_ = s.save()
	sid := randomString(32)
	id := Identity{User: u.Name, Role: u.Role, Via: "session", AllVMs: u.AllVMs}
	s.sessions[hashToken(sid)] = &session{id: id, created: now, seen: now}
	s.saveSessions()
	return sid, &id, nil
}

// Session returns a session's identity (nil: none, or expired).
func (s *Store) Session(sid string) *Identity {
	if sid == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashToken(sid)
	se := s.sessions[k]
	now := time.Now()
	if se == nil {
		return nil
	}
	if now.Sub(se.seen) > sessionIdle || now.Sub(se.created) > sessionMax {
		delete(s.sessions, k)
		s.saveSessions()
		return nil
	}
	// The user's current role: a change applies at once.
	u := s.users[se.id.User]
	if u == nil || u.Disabled {
		delete(s.sessions, k)
		s.saveSessions()
		return nil
	}
	se.seen = now
	if now.Sub(s.saveSeen) > 5*time.Minute {
		s.saveSessions()
	}
	id := se.id
	id.Role, id.AllVMs = u.Role, u.AllVMs
	return &id
}

// Logout ends a session.
func (s *Store) Logout(sid string) {
	s.mu.Lock()
	delete(s.sessions, hashToken(sid))
	s.saveSessions()
	s.mu.Unlock()
}

// endSessions ends a user's sessions (the caller holds mu).
func (s *Store) endSessions(name string) {
	for k, se := range s.sessions {
		if se.id.User == name {
			delete(s.sessions, k)
		}
	}
	s.saveSessions()
}

// ---------------------------------------------------------------- tokens

// Verify returns the identity of a bearer token: QFA_TOKEN (an admin) or
// an API token.
func (s *Store) Verify(tok string) *Identity {
	if s.Master(tok) {
		return &Identity{User: "qfa_token", Role: Admin, Via: "master"}
	}
	if !s.Enabled() || !strings.HasPrefix(tok, tokenPrefix) {
		return nil
	}
	id, _, ok := strings.Cut(strings.TrimPrefix(tok, tokenPrefix), "_")
	if !ok {
		return nil
	}
	h := hashToken(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for _, u := range s.users {
		for i := range u.Tokens {
			t := &u.Tokens[i]
			if t.ID != id || subtle.ConstantTimeCompare([]byte(t.Hash), []byte(h)) != 1 {
				continue
			}
			if u.Disabled || t.Expires != nil && now.After(*t.Expires) {
				return nil
			}
			// At most the user's current role.
			role := t.Role
			if !u.Role.AtLeast(role) {
				role = u.Role
			}
			if t.LastUsed == nil || now.Sub(*t.LastUsed) > time.Minute {
				t.LastUsed = &now
				if now.Sub(s.saveUsed) > time.Minute {
					s.saveUsed = now
					_ = s.save()
				}
			}
			return &Identity{User: u.Name, Role: role, Via: "token", Token: t.ID, AllVMs: u.AllVMs}
		}
	}
	return nil
}

// CreateToken makes an API token for a user; the secret is returned once.
func (s *Store) CreateToken(user, name string, role Role, ttl time.Duration) (string, *TokenInfo, error) {
	if !tokenNameRe.MatchString(name) {
		return "", nil, errors.New("token name: 1 to 64 letters, digits, spaces, . _ -")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[user]
	if u == nil {
		return "", nil, fmt.Errorf("no user %q", user)
	}
	if role == "" {
		role = u.Role
	}
	if !role.Valid() || !u.Role.AtLeast(role) {
		return "", nil, fmt.Errorf("role %q: admin, operator or viewer, at most the user's (%s)", role, u.Role)
	}
	if len(u.Tokens) >= maxTokensPer {
		return "", nil, fmt.Errorf("at most %d tokens per user", maxTokensPer)
	}
	id := strings.ToLower(randomString(6))
	id = strings.NewReplacer("_", "x", "-", "y").Replace(id)
	secret := tokenPrefix + id + "_" + randomString(30)
	t := Token{ID: id, Name: name, Role: role, Hash: hashToken(secret), Created: time.Now().UTC()}
	if ttl > 0 {
		e := t.Created.Add(ttl)
		t.Expires = &e
	}
	u.Tokens = append(u.Tokens, t)
	if err := s.save(); err != nil {
		return "", nil, err
	}
	info := tokenInfo(t)
	return secret, &info, nil
}

// DeleteToken revokes a user's token.
func (s *Store) DeleteToken(user, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[user]
	if u == nil {
		return fmt.Errorf("no user %q", user)
	}
	for i, t := range u.Tokens {
		if t.ID == id {
			u.Tokens = append(u.Tokens[:i], u.Tokens[i+1:]...)
			return s.save()
		}
	}
	return fmt.Errorf("user %s has no token %q", user, id)
}

// ---------------------------------------------------------------- users

func tokenInfo(t Token) TokenInfo {
	return TokenInfo{ID: t.ID, Name: t.Name, Role: t.Role, Created: t.Created, Expires: t.Expires, LastUsed: t.LastUsed}
}

func info(u *User) UserInfo {
	ui := UserInfo{Name: u.Name, Role: u.Role, Disabled: u.Disabled, AllVMs: u.AllVMs, Created: u.Created, LastLogin: u.LastLogin, Tokens: []TokenInfo{}}
	for _, t := range u.Tokens {
		ui.Tokens = append(ui.Tokens, tokenInfo(t))
	}
	return ui
}

// Users lists the users.
func (s *Store) Users() []UserInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []UserInfo{}
	for _, u := range s.users {
		out = append(out, info(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// User returns a user.
func (s *Store) User(name string) (*UserInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return nil, fmt.Errorf("no user %q", name)
	}
	ui := info(u)
	return &ui, nil
}

// AddUser creates a user.
func (s *Store) AddUser(name string, role Role, password string) error {
	if !s.Enabled() {
		return errors.New("access control is off (QFA_AUTH=users turns it on)")
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRe.MatchString(name) || name == "qfa_token" {
		return fmt.Errorf("user name %q: lowercase letters, digits, . _ -, starting with a letter", name)
	}
	if !role.Valid() {
		return fmt.Errorf("role %q: admin, operator or viewer", role)
	}
	if err := checkPasswordRules(password); err != nil {
		return err
	}
	h := hashPassword(password)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[name] != nil {
		return fmt.Errorf("user %q exists", name)
	}
	s.users[name] = &User{Name: name, Role: role, Password: h, Created: time.Now().UTC()}
	return s.save()
}

// admins counts the enabled admins other than name (the caller holds mu).
func (s *Store) otherAdmins(name string) int {
	n := 0
	for _, u := range s.users {
		if u.Name != name && u.Role == Admin && !u.Disabled {
			n++
		}
	}
	return n
}

// Update changes a user: role, password, disabled (nil: unchanged).
func (s *Store) Update(name string, role *Role, password *string, disabled *bool) error {
	var h string
	if password != nil {
		if err := checkPasswordRules(*password); err != nil {
			return err
		}
		h = hashPassword(*password)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return fmt.Errorf("no user %q", name)
	}
	if role != nil && !role.Valid() {
		return fmt.Errorf("role %q: admin, operator or viewer", *role)
	}
	demoted := role != nil && *role != Admin || disabled != nil && *disabled
	if u.Role == Admin && demoted && s.otherAdmins(name) == 0 {
		return errors.New("the last admin stays an enabled admin")
	}
	if role != nil {
		u.Role = *role
	}
	if h != "" {
		u.Password = h
		s.endSessions(name)
	}
	if disabled != nil {
		u.Disabled = *disabled
		if u.Disabled {
			s.endSessions(name)
		}
	}
	return s.save()
}

// SetAllVMs sets whether a user works on every VM.
func (s *Store) SetAllVMs(name string, all bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return fmt.Errorf("no user %q", name)
	}
	u.AllVMs = all
	return s.save()
}

// Exists reports whether a user exists.
func (s *Store) Exists(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.users[name] != nil
}

// DeleteUser removes a user, its tokens and sessions.
func (s *Store) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return fmt.Errorf("no user %q", name)
	}
	if u.Role == Admin && s.otherAdmins(name) == 0 {
		return errors.New("the last admin cannot be deleted")
	}
	delete(s.users, name)
	s.endSessions(name)
	return s.save()
}

// ChangeOwnPassword changes a user's password after checking the old one.
func (s *Store) ChangeOwnPassword(name, old, password string) error {
	s.mu.Lock()
	u := s.users[name]
	s.mu.Unlock()
	if u == nil {
		return fmt.Errorf("no user %q", name)
	}
	if !checkPassword(u.Password, old) {
		return errors.New("the current password is wrong")
	}
	return s.Update(name, nil, &password, nil)
}

// ---------------------------------------------------------------- context

type ctxKey struct{}

// With returns ctx carrying an identity.
func With(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// From returns the identity ctx carries (nil: none).
func From(ctx context.Context) *Identity {
	id, _ := ctx.Value(ctxKey{}).(*Identity)
	return id
}
