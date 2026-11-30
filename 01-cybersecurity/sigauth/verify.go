package sigauth

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Error is an authentication/authorisation failure with a stable machine code.
type Error struct {
	Code   string // e.g. "stale_timestamp"
	Status int    // HTTP status to return
	Msg    string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(status int, code, msg string) *Error { return &Error{Code: code, Status: status, Msg: msg} }

// Stable error codes (the frontend's Security Gate panel groups by these).
const (
	CodeMissingAuth       = "missing_auth"
	CodeUnknownKey        = "unknown_key"
	CodeBadTimestamp      = "bad_timestamp"
	CodeStaleTimestamp    = "stale_timestamp"
	CodeBadSignature      = "bad_signature"
	CodeReplayedNonce     = "replayed_nonce"
	CodeInsufficientScope = "insufficient_scope"
	CodeSignatureRequired = "signature_required"
)

// Verifier authenticates HTTP requests.
type Verifier struct {
	Keys   *Keyring
	Skew   time.Duration // max |now - timestamp|
	Nonces *NonceCache
	Now    func() time.Time
}

// NewVerifier returns a verifier with a nonce cache sized for the skew window.
func NewVerifier(keys *Keyring, skew time.Duration) *Verifier {
	return &Verifier{Keys: keys, Skew: skew, Nonces: NewNonceCache(2*skew, 1_000_000), Now: time.Now}
}

// Result describes an authenticated caller.
type Result struct {
	Key    *Key
	Method string // "hmac", "bearer", "session" or "ed25519"
	Epoch  uint64 // ed25519 only: the key epoch that signed the request
}

// Authenticate checks a request. body must be the exact raw bytes received.
// If requireSignature is true, bearer tokens are refused (used for writes).
func (v *Verifier) Authenticate(r *http.Request, body []byte, requireSignature bool) (*Result, error) {
	if sig := r.Header.Get(HeaderSignature); sig != "" || r.Header.Get(HeaderKeyID) != "" {
		k, err := v.verifyHMAC(r, body)
		if err != nil {
			return nil, err
		}
		return &Result{Key: k, Method: "hmac"}, nil
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		if requireSignature {
			return nil, fail(http.StatusUnauthorized, CodeSignatureRequired, "this endpoint requires an HMAC-signed request")
		}
		k, ok := v.Keys.LookupBearer(strings.TrimPrefix(auth, "Bearer "))
		if !ok {
			return nil, fail(http.StatusUnauthorized, CodeUnknownKey, "invalid bearer token")
		}
		return &Result{Key: k, Method: "bearer"}, nil
	}
	return nil, fail(http.StatusUnauthorized, CodeMissingAuth, "missing credentials")
}

func (v *Verifier) verifyHMAC(r *http.Request, body []byte) (*Key, error) {
	keyID := r.Header.Get(HeaderKeyID)
	ts := r.Header.Get(HeaderTimestamp)
	nonce := r.Header.Get(HeaderNonce)
	sig := r.Header.Get(HeaderSignature)
	if keyID == "" || ts == "" || nonce == "" || sig == "" {
		return nil, fail(http.StatusUnauthorized, CodeMissingAuth, "signed requests need key id, timestamp, nonce and signature headers")
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return nil, fail(http.StatusUnauthorized, CodeMissingAuth, "nonce must be 16-128 chars")
	}
	key, ok := v.Keys.Lookup(keyID)
	if !ok {
		return nil, fail(http.StatusUnauthorized, CodeUnknownKey, "unknown key id")
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return nil, fail(http.StatusUnauthorized, CodeBadTimestamp, "timestamp must be unix seconds")
	}
	// Signature first: unauthenticated callers must not be able to learn
	// anything about clock skew or burn other clients' nonces.
	sts := StringToSign(r.Method, r.URL.RequestURI(), ts, nonce, r.Header.Get(HeaderIdempotency), body)
	if !equalHex(Sign([]byte(key.Secret), sts), sig) {
		return nil, fail(http.StatusUnauthorized, CodeBadSignature, "signature does not match request")
	}
	now := v.Now()
	drift := now.Sub(time.Unix(unix, 0))
	if drift > v.Skew || drift < -v.Skew {
		return nil, fail(http.StatusUnauthorized, CodeStaleTimestamp, "timestamp outside allowed skew window of "+v.Skew.String())
	}
	if !v.Nonces.Remember(keyID+"/"+nonce, now) {
		return nil, fail(http.StatusUnauthorized, CodeReplayedNonce, "nonce already used: request replay detected")
	}
	return key, nil
}

// Require returns a 403 error if the caller lacks scope s.
func Require(res *Result, s Scope) error {
	if res == nil || !res.Key.Has(s) {
		return fail(http.StatusForbidden, CodeInsufficientScope, "credential lacks scope "+string(s))
	}
	return nil
}

// AsError unwraps a *Error.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// NonceCache remembers (key, nonce) pairs for ttl. ttl must be at least 2x
// the skew window so that a nonce cannot be forgotten while its timestamp is
// still acceptable. A capacity bound stops memory exhaustion attacks; when
// full we fail closed (reject) rather than forget nonces.
type NonceCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	capacity int
	seen     map[string]time.Time
	lastGC   time.Time
}

func NewNonceCache(ttl time.Duration, capacity int) *NonceCache {
	return &NonceCache{ttl: ttl, capacity: capacity, seen: make(map[string]time.Time)}
}

// Remember records the nonce and reports whether it was new.
func (c *NonceCache) Remember(id string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.lastGC) > c.ttl/4 || len(c.seen) >= c.capacity {
		for k, exp := range c.seen {
			if now.After(exp) {
				delete(c.seen, k)
			}
		}
		c.lastGC = now
	}
	if exp, ok := c.seen[id]; ok && now.Before(exp) {
		return false
	}
	if len(c.seen) >= c.capacity {
		return false
	}
	c.seen[id] = now.Add(c.ttl)
	return true
}

// Len is the number of live nonces (for metrics).
func (c *NonceCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}
