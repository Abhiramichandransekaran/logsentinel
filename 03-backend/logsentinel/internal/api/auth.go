package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"logsentinel/internal/canon"
	"logsentinel/internal/store"
	"sigauth"
)

// People sign in with username + password and get an HttpOnly, SameSite=Strict
// session cookie. Agents keep using HMAC-signed API keys. Both resolve to the
// same scope model, so every endpoint has exactly one authorisation rule.

const (
	sessionCookie = "ls_session"
	sessionTTL    = 8 * time.Hour
	csrfHeader    = "X-LS-CSRF"
	auditStream   = "ls-workbench" // the workbench audits its own logins
)

// RoleScopes maps a person's role to API scopes.
var RoleScopes = map[string][]sigauth.Scope{
	"analyst": {sigauth.ScopeRead},
	"auditor": {sigauth.ScopeRead, sigauth.ScopeAudit},
	"admin":   {sigauth.ScopeRead, sigauth.ScopeAudit, sigauth.ScopeLab, sigauth.ScopeAdmin},
}

func authErr(status int, code, msg string) *sigauth.Error {
	return &sigauth.Error{Status: status, Code: code, Msg: msg}
}

// authenticate resolves the caller: a session cookie (people) or an HMAC
// signature / bearer API key (machines).
func (s *Server) authenticate(r *http.Request, body []byte, requireSig bool) (*sigauth.Result, *store.User, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || r.Header.Get(sigauth.HeaderSignature) != "" || r.Header.Get("Authorization") != "" {
		res, err := s.Auth.Authenticate(r, body, requireSig)
		return res, nil, err
	}
	if requireSig {
		return nil, nil, authErr(401, sigauth.CodeSignatureRequired, "this endpoint requires an HMAC-signed request")
	}
	// Cookies are sent automatically by browsers, so state-changing requests
	// must also carry a custom header that a cross-site form cannot set.
	if r.Method != http.MethodGet && r.Header.Get(csrfHeader) != "1" {
		return nil, nil, authErr(403, "csrf_header_missing", "state-changing requests need the "+csrfHeader+" header")
	}
	u, err := s.Store.LookupSession(r.Context(), c.Value)
	if err != nil {
		return nil, nil, authErr(401, "session_expired", "your session has expired, please sign in again")
	}
	return &sigauth.Result{Key: &sigauth.Key{ID: u.Username, Scopes: RoleScopes[u.Role]}, Method: "session"}, u, nil
}

// ---- login throttling -------------------------------------------------------

// loginLimiter locks an (ip, username) pair after 5 failures in 10 minutes and
// an IP after 20, for 10 minutes. It is bounded so it cannot be used to
// exhaust memory.
type loginLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

const (
	limitWindow  = 10 * time.Minute
	limitPerUser = 5
	limitPerIP   = 20
	limitPerName = 10 // same username from any number of addresses
)

func (l *loginLimiter) recent(key string, now time.Time) []time.Time {
	ts := l.hits[key]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > limitWindow {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.hits, key)
	} else {
		l.hits[key] = ts
	}
	return ts
}

func (l *loginLimiter) blocked(ip, user string, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, max := range map[string]int{"u|" + ip + "|" + user: limitPerUser, "i|" + ip: limitPerIP, "n|" + user: limitPerName} {
		if ts := l.recent(key, now); len(ts) >= max {
			return limitWindow - now.Sub(ts[len(ts)-max]), true
		}
	}
	return 0, false
}

func (l *loginLimiter) fail(ip, user string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 100_000 {
		l.hits = map[string][]time.Time{}
	}
	for _, key := range []string{"u|" + ip + "|" + user, "i|" + ip, "n|" + user} {
		l.hits[key] = append(l.recent(key, now), now)
	}
}

func (l *loginLimiter) reset(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, "u|"+ip+"|"+user)
	delete(l.hits, "n|"+user)
}

// ---- handlers ------------------------------------------------------------------

type meResponse struct {
	Username    string          `json:"username"`
	DisplayName string          `json:"display_name"`
	Role        string          `json:"role"`
	Scopes      []sigauth.Scope `json:"scopes"`
	Method      string          `json:"method"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	LastLoginAt *time.Time      `json:"last_login_at,omitempty"`
}

func meFrom(res *sigauth.Result, u *store.User) meResponse {
	if u != nil {
		return meResponse{Username: u.Username, DisplayName: u.DisplayName, Role: u.Role, Scopes: res.Key.Scopes, Method: res.Method, LastLoginAt: u.LastLoginAt}
	}
	return meResponse{Username: res.Key.ID, DisplayName: res.Key.ID, Role: "api-key", Scopes: res.Key.Scopes, Method: res.Method}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(csrfHeader) != "1" {
		writeErr(w, 403, "csrf_header_missing", "missing "+csrfHeader+" header")
		return
	}
	body, err := readBody(w, r, 4<<10)
	if err != nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, 400, "invalid_json", "expected {username, password}")
		return
	}
	user := strings.ToLower(strings.TrimSpace(req.Username))
	ip := remoteIP(r)
	now := time.Now()
	if wait, blocked := s.limiter.blocked(ip, user, now); blocked {
		w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		s.Metrics.Reject(Rejection{At: now.UTC(), Code: "login_rate_limited", Status: 429, KeyID: user, RemoteIP: ip, Path: r.URL.Path, Message: "too many failed sign-ins"})
		s.auditLogin(user, ip, r.UserAgent(), "failure", "rate_limited")
		writeErr(w, 429, "too_many_attempts", fmt.Sprintf("Too many failed attempts. Try again in %d minute(s).", int(wait.Minutes())+1))
		return
	}
	u, err := s.Store.CheckPassword(r.Context(), user, req.Password)
	if err != nil {
		if !errors.Is(err, store.ErrBadCredentials) {
			writeErr(w, 500, "internal", "sign-in failed")
			return
		}
		s.limiter.fail(ip, user, now)
		s.Metrics.Reject(Rejection{At: now.UTC(), Code: "login_failed", Status: 401, KeyID: user, RemoteIP: ip, Path: r.URL.Path, Message: "invalid username or password"})
		s.auditLogin(user, ip, r.UserAgent(), "failure", "bad_credentials")
		writeErr(w, 401, "invalid_credentials", "Invalid username or password.")
		return
	}
	s.limiter.reset(ip, user)
	tok, exp, err := s.Store.CreateSession(r.Context(), u.Username, ip, r.UserAgent(), sessionTTL)
	if err != nil {
		writeErr(w, 500, "internal", "could not create session")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Expires: exp, MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.Cfg.CookieSecure})
	s.auditLogin(u.Username, ip, r.UserAgent(), "success", "")
	me := meFrom(&sigauth.Result{Key: &sigauth.Key{ID: u.Username, Scopes: RoleScopes[u.Role]}, Method: "session"}, u)
	me.ExpiresAt = &exp
	writeJSON(w, 200, me)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if u, err := s.Store.LookupSession(r.Context(), c.Value); err == nil {
			s.auditEvent(u.Username, "auth.logout", "info", map[string]any{"source_ip": remoteIP(r), "outcome": "success"})
		}
		_ = s.Store.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.Cfg.CookieSecure})
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	res, u, err := s.authenticate(r, nil, false)
	if err != nil {
		ae, _ := sigauth.AsError(err)
		writeErr(w, ae.Status, ae.Code, ae.Msg)
		return
	}
	writeJSON(w, 200, meFrom(res, u))
}

// ---- user administration (admin scope) ----------------------------------------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ *sigauth.Result) {
	us, err := s.Store.ListUsers(r.Context())
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"users": us, "api_keys": s.apiKeys()})
}

func (s *Server) apiKeys() []map[string]any {
	out := []map[string]any{}
	for _, id := range s.Auth.Keys.IDs() {
		k, _ := s.Auth.Keys.Lookup(id)
		out = append(out, map[string]any{"id": k.ID, "scopes": k.Scopes, "bearer": k.Bearer})
	}
	return out
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, res *sigauth.Result, body []byte) {
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Role        string `json:"role"`
		Password    string `json:"password"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, 400, "invalid_json", "expected {username, display_name, role, password}")
		return
	}
	u, err := s.Store.CreateUser(r.Context(), strings.ToLower(strings.TrimSpace(req.Username)), strings.TrimSpace(req.DisplayName), req.Role, req.Password, res.Key.ID)
	switch {
	case errors.Is(err, store.ErrUserExists):
		writeErr(w, 409, "user_exists", err.Error())
		return
	case errors.Is(err, store.ErrBadUsername), errors.Is(err, store.ErrBadRole), errors.Is(err, store.ErrWeakPassword):
		writeErr(w, 400, "invalid_user", err.Error())
		return
	case err != nil:
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	s.auditEvent(res.Key.ID, "user.create", "medium", map[string]any{"source_ip": remoteIP(r), "target": u.Username, "role": u.Role, "outcome": "success"})
	writeJSON(w, 201, u)
}

func (s *Server) setUserDisabled(w http.ResponseWriter, r *http.Request, res *sigauth.Result, body []byte) {
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, 400, "invalid_json", "expected {disabled}")
		return
	}
	name := r.PathValue("username")
	if name == res.Key.ID && req.Disabled {
		writeErr(w, 400, "cannot_disable_self", "you cannot disable your own account")
		return
	}
	err := s.Store.SetDisabled(r.Context(), name, req.Disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, 404, "user_not_found", "no such user")
		return
	}
	if err != nil {
		writeErr(w, 500, "db_error", err.Error())
		return
	}
	action := "user.enable"
	if req.Disabled {
		action = "user.disable"
	}
	s.auditEvent(res.Key.ID, action, "medium", map[string]any{"source_ip": remoteIP(r), "target": name, "outcome": "success"})
	writeJSON(w, 200, map[string]any{"username": name, "disabled": req.Disabled})
}

// admin wraps a POST that needs the admin scope.
func (s *Server) admin(h func(http.ResponseWriter, *http.Request, *sigauth.Result, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := readBody(w, r, 16<<10)
		if err != nil {
			return
		}
		res, _, err := s.authenticate(r, body, false)
		if err == nil {
			err = sigauth.Require(res, sigauth.ScopeAdmin)
		}
		if err != nil {
			s.authFail(w, r, res, err)
			return
		}
		h(w, r, res, body)
	}
}

// ---- self-audit: workbench activity goes into its own hash chain -----------

func (s *Server) auditLogin(user, ip, ua, outcome, reason string) {
	actor := user
	if !reActor.MatchString(actor) {
		actor = "invalid-username"
	}
	if len(ua) > 120 {
		ua = ua[:120]
	}
	sev := "info"
	if outcome == "failure" {
		sev = "low"
	}
	p := map[string]any{"source_ip": ip, "outcome": outcome, "user_agent": ua, "channel": "workbench"}
	if reason != "" {
		p["reason"] = reason
	}
	s.auditEvent(actor, "auth.login", sev, p)
}

func (s *Server) auditEvent(actor, action, severity string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	idb := make([]byte, 8)
	_, _ = rand.Read(idb)
	now := time.Now()
	ev, fe := validateEvent(eventInput{EventID: "wb-" + hex.EncodeToString(idb), OccurredAt: canon.Time(now), Actor: actor, Action: action, Severity: severity, Payload: raw}, "workbench", now)
	if fe != nil {
		slog.Warn("audit event rejected", "field", fe.Field, "msg", fe.Message)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, _, err := s.Store.Ingest(ctx, auditStream, "", "", []store.NewEvent{ev}, func(*store.IngestOutcome) (int, []byte) { return 201, nil }); err != nil {
		slog.Warn("audit event not stored", "err", err)
	}
}
