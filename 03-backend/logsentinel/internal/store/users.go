package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"
)

// User is a workbench account (people). Agents use API keys instead.
type User struct {
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	Disabled    bool       `json:"disabled"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

var (
	ErrBadCredentials = errors.New("invalid username or password")
	ErrUserExists     = errors.New("username already exists")
	ErrNoSession      = errors.New("session expired or invalid")
	ErrWeakPassword   = errors.New("password must be at least 10 characters")
	ErrBadUsername    = errors.New("username must be 3-32 chars of a-z 0-9 . _ -")
	ErrBadRole        = errors.New("role must be analyst, auditor or admin")
	ReUsername        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)
)

// Roles are the only privilege levels a person can hold.
var Roles = map[string]bool{"analyst": true, "auditor": true, "admin": true}

const bcryptCost = 12

// dummyHash is compared against when the user does not exist, so a login
// attempt costs the same time whether or not the username is real (no user
// enumeration by timing).
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("logsentinel-timing-equaliser"), bcryptCost)

// CreateUser adds an account.
func (s *Store) CreateUser(ctx context.Context, username, displayName, role, password, createdBy string) (*User, error) {
	if !ReUsername.MatchString(username) {
		return nil, ErrBadUsername
	}
	if !Roles[role] {
		return nil, ErrBadRole
	}
	if len(password) < 10 || len(password) > 72 {
		return nil, ErrWeakPassword
	}
	if displayName == "" {
		displayName = username
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return nil, err
	}
	u := &User{}
	err = s.Pool.QueryRow(ctx, `INSERT INTO users (username, display_name, password_hash, role, created_by) VALUES ($1,$2,$3,$4,$5)
		RETURNING username, display_name, role, disabled, created_by, created_at, last_login_at`,
		username, displayName, string(hash), role, createdBy).
		Scan(&u.Username, &u.DisplayName, &u.Role, &u.Disabled, &u.CreatedBy, &u.CreatedAt, &u.LastLoginAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return nil, ErrUserExists
	}
	return u, err
}

// CheckPassword verifies credentials in constant-ish time.
func (s *Store) CheckPassword(ctx context.Context, username, password string) (*User, error) {
	var hash string
	u := &User{}
	err := s.Pool.QueryRow(ctx, `SELECT username, display_name, role, disabled, created_by, created_at, last_login_at, password_hash FROM users WHERE username = $1`, username).
		Scan(&u.Username, &u.DisplayName, &u.Role, &u.Disabled, &u.CreatedBy, &u.CreatedAt, &u.LastLoginAt, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return nil, ErrBadCredentials
	}
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || u.Disabled {
		return nil, ErrBadCredentials
	}
	return u, nil
}

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// CreateSession issues a random session token for a verified user.
func (s *Store) CreateSession(ctx context.Context, username, ip, ua string, ttl time.Duration) (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	exp := time.Now().Add(ttl).UTC()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO sessions (token_hash, username, expires_at, ip, user_agent) VALUES ($1,$2,$3,$4,$5)`, tokenHash(tok), username, exp, ip, ua); err != nil {
		return "", time.Time{}, err
	}
	_, _ = s.Pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE username = $1`, username)
	_, _ = s.Pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`) // housekeeping
	return tok, exp, nil
}

// LookupSession resolves a session token to an active user.
func (s *Store) LookupSession(ctx context.Context, tok string) (*User, error) {
	if tok == "" || len(tok) > 100 {
		return nil, ErrNoSession
	}
	u := &User{}
	err := s.Pool.QueryRow(ctx, `SELECT u.username, u.display_name, u.role, u.disabled, u.created_by, u.created_at, u.last_login_at
		FROM sessions s JOIN users u USING (username) WHERE s.token_hash = $1 AND s.expires_at > now() AND NOT u.disabled`, tokenHash(tok)).
		Scan(&u.Username, &u.DisplayName, &u.Role, &u.Disabled, &u.CreatedBy, &u.CreatedAt, &u.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoSession
	}
	return u, err
}

// DeleteSession logs a session out.
func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, tokenHash(tok))
	return err
}

// ListUsers returns all accounts with their active session count.
func (s *Store) ListUsers(ctx context.Context) ([]UserRow, error) {
	rows, err := s.Pool.Query(ctx, `SELECT u.username, u.display_name, u.role, u.disabled, u.created_by, u.created_at, u.last_login_at,
		(SELECT count(*) FROM sessions s WHERE s.username = u.username AND s.expires_at > now())
		FROM users u ORDER BY u.role DESC, u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserRow{}
	for rows.Next() {
		var r UserRow
		if err := rows.Scan(&r.Username, &r.DisplayName, &r.Role, &r.Disabled, &r.CreatedBy, &r.CreatedAt, &r.LastLoginAt, &r.ActiveSessions); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UserRow is a user plus live session count.
type UserRow struct {
	User
	ActiveSessions int `json:"active_sessions"`
}

// SetDisabled enables/disables an account; disabling revokes its sessions.
func (s *Store) SetDisabled(ctx context.Context, username string, disabled bool) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE users SET disabled = $2 WHERE username = $1`, username, disabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	if disabled {
		_, err = s.Pool.Exec(ctx, `DELETE FROM sessions WHERE username = $1`, username)
	}
	return err
}

// DemoAccount is a seeded account shown on the sign-in page in demo mode.
type DemoAccount struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	Blurb       string `json:"blurb"`
}

// DemoAccounts are created on startup when LS_DEMO_USERS=true.
var DemoAccounts = []DemoAccount{
	{"priya.analyst", "Analyst#Demo2026", "Priya Raman", "analyst", "Monitors the live stream and investigates incidents"},
	{"arjun.auditor", "Auditor#Demo2026", "Arjun Mehta", "auditor", "Adds cryptographic chain verification"},
	{"admin", "Admin#Demo2026!", "Security Admin", "admin", "Runs the Forensics Lab and manages users"},
}

// SeedDemoUsers creates the demo accounts if they don't exist.
func (s *Store) SeedDemoUsers(ctx context.Context) error {
	for _, d := range DemoAccounts {
		if _, err := s.CreateUser(ctx, d.Username, d.DisplayName, d.Role, d.Password, "seed"); err != nil && !errors.Is(err, ErrUserExists) {
			return err
		}
	}
	return nil
}
