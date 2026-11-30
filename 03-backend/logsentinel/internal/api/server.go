// Package api is LogSentinel's HTTP layer.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"logsentinel/internal/checkpoint"
	"logsentinel/internal/hlc"
	"logsentinel/internal/store"
	"sigauth"
)

// Config for the HTTP server.
type Config struct {
	LabEnabled     bool
	SelfURL        string // base URL the lab uses to attack this server over HTTP
	LabIngestKey   string // key id used by the lab as a "simulated agent"
	LabReadOnlyKey string // key id used to demonstrate scope violations
	WebDir         string // built frontend (optional)
	Version        string
	CookieSecure   bool // set the Secure flag on session cookies (behind TLS)
	TrustProxy     bool // take the client IP from the edge proxy (Cloudflare/Render) headers
	DemoUsers      bool // seeded demo accounts are advertised on the sign-in page
	// v2 Module II milestone 3
	NodeName    string // reported as served_by
	LogNodeURL  string // set on API nodes (LS_ROLE=api): forward ingest to this log node
	InternalKey string // shared key for /internal/v2/commit between API nodes and the log node
}

// Server wires handlers to the store and the authenticator.
type Server struct {
	Store   *store.Store
	Auth    *sigauth.Verifier
	Ed      *sigauth.EdVerifier // v2 Ed25519 agents (nil: /v2/logs/ingest disabled)
	Clock   *hlc.Clock
	Verifiers checkpoint.Set // v2 milestone 4: checkpoint verifier public keys
	cp        cpState
	det       *detector // v2 Module III
	Cfg     Config
	Metrics *Metrics
	limiter *loginLimiter
}

func New(st *store.Store, auth *sigauth.Verifier, cfg Config) *Server {
	trustProxy = cfg.TrustProxy
	return &Server{Store: st, Auth: auth, Cfg: cfg, Metrics: NewMetrics(), Clock: hlc.New(30 * time.Second), limiter: &loginLimiter{hits: map[string][]time.Time{}}}
}

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /v1/meta", s.meta)

	mux.HandleFunc("POST /v1/logs/ingest", s.ingest)
	mux.HandleFunc("POST /v2/logs/ingest", s.ingestV2)
	mux.HandleFunc("POST /internal/v2/commit", s.internalCommit)
	mux.HandleFunc("GET /internal/v2/checkpoint/pending", s.cpPending)
	mux.HandleFunc("POST /internal/v2/checkpoint/sign", s.cpSign)

	mux.HandleFunc("POST /v1/auth/login", s.login)
	mux.HandleFunc("POST /v1/auth/logout", s.logout)
	mux.HandleFunc("GET /v1/auth/me", s.me)
	mux.HandleFunc("GET /v1/admin/users", s.read(sigauth.ScopeAdmin, s.listUsers))
	mux.HandleFunc("POST /v1/admin/users", s.admin(s.createUser))
	mux.HandleFunc("POST /v1/admin/users/{username}/status", s.admin(s.setUserDisabled))

	mux.HandleFunc("GET /v1/stats", s.read(sigauth.ScopeRead, s.stats))
	mux.HandleFunc("GET /v1/streams", s.read(sigauth.ScopeRead, s.streams))
	mux.HandleFunc("GET /v1/events", s.read(sigauth.ScopeRead, s.events))
	mux.HandleFunc("GET /v1/forensics/verify", s.read(sigauth.ScopeAudit, s.verify))
	mux.HandleFunc("GET /v2/tree/head", s.read(sigauth.ScopeAudit, s.v2Head))
	mux.HandleFunc("GET /v2/proof/inclusion", s.read(sigauth.ScopeAudit, s.v2Inclusion))
	mux.HandleFunc("GET /v2/proof/consistency", s.read(sigauth.ScopeAudit, s.v2Consistency))
	mux.HandleFunc("GET /v2/leaf", s.read(sigauth.ScopeAudit, s.v2Leaf))
	mux.HandleFunc("GET /v2/agents", s.read(sigauth.ScopeAudit, s.agents))
	mux.HandleFunc("GET /v2/checkpoints", s.read(sigauth.ScopeAudit, s.checkpoints))
	mux.HandleFunc("GET /v2/divergence", s.read(sigauth.ScopeAudit, s.divergence))
	mux.HandleFunc("GET /v2/detections", s.read(sigauth.ScopeRead, s.detections))
	mux.HandleFunc("GET /v1/forensics/anomalies", s.read(sigauth.ScopeRead, s.anomalies))
	mux.HandleFunc("GET /v1/forensics/timeline", s.read(sigauth.ScopeRead, s.timeline))
	mux.HandleFunc("GET /v1/whoami", s.read("", s.whoami))

	mux.HandleFunc("POST /v1/lab/scenario", s.lab(s.scenario))
	mux.HandleFunc("POST /v1/lab/tamper", s.lab(s.tamper))
	mux.HandleFunc("POST /v1/lab/reset", s.lab(s.reset))

	if s.Cfg.WebDir != "" {
		mux.Handle("/", spa(s.Cfg.WebDir))
	}
	return s.middleware(mux)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		h.Set("Cache-Control", "no-store")
		rw := &statusWriter{ResponseWriter: w, status: 200}
		defer func() {
			if v := recover(); v != nil {
				slog.Error("panic", "err", v, "path", r.URL.Path)
				writeErr(rw, http.StatusInternalServerError, "internal", "internal server error")
			}
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				slog.Info("http", "method", r.Method, "path", r.URL.Path, "status", rw.status, "ms", time.Since(start).Milliseconds())
			}
		}()
		next.ServeHTTP(rw, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// read wraps a GET handler with authentication + a scope check.
func (s *Server) read(scope sigauth.Scope, h func(http.ResponseWriter, *http.Request, *sigauth.Result)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		res, _, err := s.authenticate(r, nil, false)
		if err == nil && scope != "" {
			err = sigauth.Require(res, scope)
		}
		if err != nil {
			s.authFail(w, r, res, err)
			return
		}
		// v2: PostgreSQL trails the log by milliseconds; reads wait for what was
		// already acknowledged (read-your-writes).
		if err := s.Store.Barrier(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "projection_lag", err.Error())
			return
		}
		h(w, r, res)
	}
}

// lab wraps a lab endpoint: lab must be enabled and the caller needs "lab".
func (s *Server) lab(h func(http.ResponseWriter, *http.Request, *sigauth.Result, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.Cfg.LabEnabled {
			writeErr(w, http.StatusNotFound, "lab_disabled", "the forensics lab is disabled on this server (LS_LAB_ENABLED=false)")
			return
		}
		body, err := readBody(w, r, 64<<10)
		if err != nil {
			return
		}
		res, _, err := s.authenticate(r, body, false)
		if err == nil {
			err = sigauth.Require(res, sigauth.ScopeLab)
		}
		if err != nil {
			s.authFail(w, r, res, err)
			return
		}
		if err := s.Store.Barrier(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, "projection_lag", err.Error())
			return
		}
		h(w, r, res, body)
	}
}

func (s *Server) authFail(w http.ResponseWriter, r *http.Request, res *sigauth.Result, err error) {
	ae, ok := sigauth.AsError(err)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	keyID := r.Header.Get(sigauth.HeaderKeyID)
	if keyID == "" {
		keyID = r.Header.Get(sigauth.HeaderAgent)
	}
	if res != nil {
		keyID = res.Key.ID
	}
	if ae.Code != "session_expired" { // an expired browser session is not an attack
		s.Metrics.Reject(Rejection{At: time.Now().UTC(), Code: ae.Code, Status: ae.Status, KeyID: keyID, RemoteIP: remoteIP(r), Path: r.URL.Path, Message: ae.Msg})
	}
	slog.Warn("auth rejected", "code", ae.Code, "key", keyID, "ip", remoteIP(r), "path", r.URL.Path)
	writeErr(w, ae.Status, ae.Code, ae.Msg)
}

// trustProxy is set once at startup; only enable it when the app is reachable
// exclusively through a proxy that overwrites these headers (e.g. Render behind
// Cloudflare). Otherwise clients could spoof their address.
var trustProxy bool

func remoteIP(r *http.Request) string {
	if trustProxy {
		for _, h := range []string{"CF-Connecting-IP", "True-Client-IP"} {
			if ip := net.ParseIP(strings.TrimSpace(r.Header.Get(h))); ip != nil {
				return ip.String()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if ip := net.ParseIP(strings.TrimSpace(strings.Split(xff, ",")[0])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds limit")
		} else {
			writeErr(w, http.StatusBadRequest, "bad_body", err.Error())
		}
		return nil, err
	}
	return b, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// APIError is the uniform error envelope.
type APIError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
		Details any    `json:"details,omitempty"`
	} `json:"error"`
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeErrDetails(w, status, code, msg, nil)
}

func writeErrDetails(w http.ResponseWriter, status int, code, msg string, details any) {
	var e APIError
	e.Error.Code, e.Error.Message, e.Error.Details = code, msg, details
	writeJSON(w, status, e)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Pool.Ping(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "db_unavailable", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ok"})
}

func (s *Server) meta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"name": "LogSentinel", "version": s.Cfg.Version, "lab_enabled": s.Cfg.LabEnabled,
		"skew_seconds":  int(s.Auth.Skew.Seconds()),
		"hash_formula":  "SHA256(prev_hash|stream_id|event_id|occurred_at_utc|actor|action|severity|canonical_payload_json)",
		"signature":     sigauth.Algorithm + " over METHOD, request URI, timestamp, nonce, Idempotency-Key, SHA256(body)",
		"demo_accounts": s.demoAccounts(),
	})
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, res *sigauth.Result) {
	writeJSON(w, 200, map[string]any{"key_id": res.Key.ID, "scopes": res.Key.Scopes, "method": res.Method})
}

// spa serves the built frontend, falling back to index.html for client routes.
func spa(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.FromSlash(filepath.Clean("/"+r.URL.Path)))
		if st, err := os.Stat(p); err != nil || st.IsDir() {
			if !strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "no-store")
				http.ServeFile(w, r, filepath.Join(dir, "index.html"))
				return
			}
		} else if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fs.ServeHTTP(w, r)
	})
}

func (s *Server) demoAccounts() []store.DemoAccount {
	if !s.Cfg.DemoUsers {
		return []store.DemoAccount{}
	}
	return store.DemoAccounts
}
