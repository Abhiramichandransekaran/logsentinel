package sigauth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var testKeys = []Key{
	{ID: "agent-ingest", Secret: "ingest-secret-0123456789", Scopes: []Scope{ScopeIngest}},
	{ID: "analyst", Secret: "analyst-secret-0123456789", Scopes: []Scope{ScopeRead, ScopeAudit}, Bearer: true},
}

func newVerifier(t *testing.T, now time.Time) *Verifier {
	t.Helper()
	kr, err := NewKeyring(testKeys)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(kr, 5*time.Minute)
	v.Now = func() time.Time { return now }
	return v
}

func signed(t *testing.T, keyID, secret string, body []byte, at time.Time) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/logs/ingest", bytes.NewReader(body))
	r.Header.Set(HeaderIdempotency, "idem-1")
	SignRequest(r, keyID, secret, body, at)
	return r
}

func code(err error) string {
	if e, ok := AsError(err); ok {
		return e.Code
	}
	return ""
}

func TestValidSignature(t *testing.T) {
	now := time.Unix(1_764_300_000, 0)
	v := newVerifier(t, now)
	body := []byte(`{"stream_id":"auth"}`)
	res, err := v.Authenticate(signed(t, "agent-ingest", testKeys[0].Secret, body, now), body, true)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if res.Key.ID != "agent-ingest" || res.Method != "hmac" {
		t.Fatalf("unexpected result %+v", res)
	}
}

func TestAttackScenarios(t *testing.T) {
	now := time.Unix(1_764_300_000, 0)
	body := []byte(`{"stream_id":"auth","events":[]}`)
	secret := testKeys[0].Secret

	cases := []struct {
		name string
		req  func(v *Verifier) (*http.Request, []byte)
		want string
	}{
		{"altered body", func(v *Verifier) (*http.Request, []byte) {
			return signed(t, "agent-ingest", secret, body, now), []byte(`{"stream_id":"evil","events":[]}`)
		}, CodeBadSignature},
		{"wrong secret", func(v *Verifier) (*http.Request, []byte) {
			return signed(t, "agent-ingest", "not-the-real-secret-xx", body, now), body
		}, CodeBadSignature},
		{"swapped idempotency key", func(v *Verifier) (*http.Request, []byte) {
			r := signed(t, "agent-ingest", secret, body, now)
			r.Header.Set(HeaderIdempotency, "idem-2")
			return r, body
		}, CodeBadSignature},
		{"path changed", func(v *Verifier) (*http.Request, []byte) {
			r := signed(t, "agent-ingest", secret, body, now)
			r.URL.Path = "/v1/lab/reset"
			return r, body
		}, CodeBadSignature},
		{"stale timestamp", func(v *Verifier) (*http.Request, []byte) {
			return signed(t, "agent-ingest", secret, body, now.Add(-10*time.Minute)), body
		}, CodeStaleTimestamp},
		{"future timestamp", func(v *Verifier) (*http.Request, []byte) {
			return signed(t, "agent-ingest", secret, body, now.Add(10*time.Minute)), body
		}, CodeStaleTimestamp},
		{"unknown key", func(v *Verifier) (*http.Request, []byte) {
			return signed(t, "ghost", secret, body, now), body
		}, CodeUnknownKey},
		{"bad timestamp", func(v *Verifier) (*http.Request, []byte) {
			r := signed(t, "agent-ingest", secret, body, now)
			r.Header.Set(HeaderTimestamp, "yesterday")
			return r, body
		}, CodeBadTimestamp},
		{"no credentials", func(v *Verifier) (*http.Request, []byte) {
			return httptest.NewRequest(http.MethodPost, "/v1/logs/ingest", nil), nil
		}, CodeMissingAuth},
		{"bearer on write endpoint", func(v *Verifier) (*http.Request, []byte) {
			r := httptest.NewRequest(http.MethodPost, "/v1/logs/ingest", nil)
			r.Header.Set("Authorization", "Bearer "+testKeys[1].Secret)
			return r, nil
		}, CodeSignatureRequired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, now)
			r, b := tc.req(v)
			_, err := v.Authenticate(r, b, true)
			if got := code(err); got != tc.want {
				t.Fatalf("want %s, got %v", tc.want, err)
			}
		})
	}
}

func TestReplayRejectedButRetryAccepted(t *testing.T) {
	now := time.Unix(1_764_300_000, 0)
	v := newVerifier(t, now)
	body := []byte(`{"x":1}`)
	r1 := signed(t, "agent-ingest", testKeys[0].Secret, body, now)

	// Attacker captures r1 and replays the identical bytes + headers.
	replay := r1.Clone(r1.Context())
	if _, err := v.Authenticate(r1, body, true); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Authenticate(replay, body, true); code(err) != CodeReplayedNonce {
		t.Fatalf("replay should be rejected, got %v", err)
	}
	// A legitimate client retry re-signs with a new nonce (same Idempotency-Key)
	// and must pass authentication; dedup happens at the idempotency layer.
	retry := signed(t, "agent-ingest", testKeys[0].Secret, body, now)
	if _, err := v.Authenticate(retry, body, true); err != nil {
		t.Fatalf("retry should pass auth, got %v", err)
	}
}

func TestBearerAndScopes(t *testing.T) {
	v := newVerifier(t, time.Now())
	r := httptest.NewRequest(http.MethodGet, "/v1/forensics/verify", nil)
	r.Header.Set("Authorization", "Bearer "+testKeys[1].Secret)
	res, err := v.Authenticate(r, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := Require(res, ScopeAudit); err != nil {
		t.Fatalf("analyst should have audit: %v", err)
	}
	if err := Require(res, ScopeIngest); code(err) != CodeInsufficientScope {
		t.Fatalf("analyst must not ingest, got %v", err)
	}
	// Ingest secret is not bearer-enabled.
	r2 := httptest.NewRequest(http.MethodGet, "/v1/forensics/verify", nil)
	r2.Header.Set("Authorization", "Bearer "+testKeys[0].Secret)
	if _, err := v.Authenticate(r2, nil, false); code(err) != CodeUnknownKey {
		t.Fatalf("ingest secret must not work as bearer, got %v", err)
	}
}

func TestNonceCacheExpiryAndCapacity(t *testing.T) {
	c := NewNonceCache(time.Minute, 2)
	t0 := time.Unix(0, 0)
	if !c.Remember("a", t0) || !c.Remember("b", t0) {
		t.Fatal("first use must succeed")
	}
	if c.Remember("c", t0) {
		t.Fatal("full cache must fail closed")
	}
	if !c.Remember("c", t0.Add(2*time.Minute)) {
		t.Fatal("expired entries should be collected")
	}
	if !c.Remember("a", t0.Add(2*time.Minute)) {
		t.Fatal("expired nonce may be reused once its timestamp is stale anyway")
	}
}
