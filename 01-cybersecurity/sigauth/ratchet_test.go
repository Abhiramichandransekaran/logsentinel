package sigauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

var seed0 = bytes.Repeat([]byte{7}, 32)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *fakeClock               { return &fakeClock{t: time.UnixMilli(1_764_000_000_000)} }
func body(n int) []byte                  { return bytes.Repeat([]byte("x"), n) }
func newReq(b []byte) *http.Request {
	return httptest.NewRequest("POST", "/v2/logs/ingest", bytes.NewReader(b))
}

func newAgent(t *testing.T, c *fakeClock) *Agent {
	t.Helper()
	a, err := NewAgent("agent-v2", seed0)
	if err != nil {
		t.Fatal(err)
	}
	a.Now = c.now
	return a
}

type rig struct {
	t     *testing.T
	clock *fakeClock
	agent *Agent
	v     *EdVerifier
	store *MemEpochs
}

func newRig(t *testing.T) *rig {
	c := newClock()
	a := newAgent(t, c)
	st := NewMemEpochs()
	v, err := NewEdVerifier(context.Background(), []AgentKey{{ID: "agent-v2", Pub: PublicKeyForSeed(seed0), Scopes: []Scope{ScopeIngest}}},
		st, NewMemReplay(120*time.Second, 1000), c.now)
	if err != nil {
		t.Fatal(err)
	}
	return &rig{t: t, clock: c, agent: a, v: v, store: st}
}

// send signs and verifies one request carrying n events; acknowledges like a client.
func (r *rig) send(n int) (*Result, error) {
	b := body(10)
	req := newReq(b)
	if err := r.agent.Sign(req, b, n); err != nil {
		r.t.Fatal(err)
	}
	res, known, err := r.v.Authenticate(context.Background(), req, b, n)
	if err == nil {
		r.agent.Acknowledge(known)
	}
	return res, err
}

func errCode(err error) string {
	if e, ok := AsError(err); ok {
		return e.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestNextSeedIsHKDFOfPreviousSeed(t *testing.T) {
	got, err := NextSeed("agent-v2", 1, seed0)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hkdf.Key(sha256.New, seed0, epochSalt("agent-v2", 1), "ed25519-seed", 32)
	if !bytes.Equal(got, want) {
		t.Fatal("NextSeed is not HKDF-SHA256(K, epoch_salt)")
	}
	other, _ := NextSeed("agent-other", 1, seed0)
	later, _ := NextSeed("agent-v2", 2, seed0)
	if bytes.Equal(got, other) || bytes.Equal(got, later) {
		t.Fatal("salt must bind agent id and epoch")
	}
}

func TestAgentRotatesAfter60Seconds(t *testing.T) {
	c := newClock()
	a := newAgent(t, c)
	pub0 := a.PublicKey()
	b := body(3)
	_ = a.Sign(newReq(b), b, 1)
	c.add(59 * time.Second)
	_ = a.Sign(newReq(b), b, 1)
	if a.Epoch() != 0 {
		t.Fatalf("rotated early: epoch %d", a.Epoch())
	}
	c.add(time.Second)
	req := newReq(b)
	_ = a.Sign(req, b, 1)
	if a.Epoch() != 1 {
		t.Fatalf("epoch = %d after 60 s, want 1", a.Epoch())
	}
	p := a.Pending()
	if len(p) != 1 || p[0].Epoch != 1 || !p[0].Verify("agent-v2", pub0) {
		t.Fatal("rotation must announce epoch 1 signed by epoch 0's key")
	}
	if req.Header.Get(HeaderAnnounce) == "" || req.Header.Get(HeaderEpoch) != "1" {
		t.Fatal("request must carry the epoch and the pending announcement")
	}
}

func TestAgentRotatesAt100kEvents(t *testing.T) {
	c := newClock()
	a := newAgent(t, c)
	b := body(3)
	for range 200 {
		_ = a.Sign(newReq(b), b, 500) // 200 * 500 = 100,000: still epoch 0
	}
	if a.Epoch() != 0 {
		t.Fatalf("rotated before 100,000 events: epoch %d", a.Epoch())
	}
	_ = a.Sign(newReq(b), b, 1)
	if a.Epoch() != 1 {
		t.Fatalf("epoch = %d after 100,001 events, want 1", a.Epoch())
	}
}

func TestRotationZeroizesOldKey(t *testing.T) {
	c := newClock()
	a := newAgent(t, c)
	oldSeed, oldPriv := a.seed, a.priv // same backing arrays
	if err := a.Rotate(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldSeed, make([]byte, 32)) || !bytes.Equal(oldPriv, make([]byte, 64)) {
		t.Fatal("old seed and private key must be overwritten with zeros")
	}
}

func TestVerifierAcceptsRotatingAgent(t *testing.T) {
	r := newRig(t)
	for i := range 5 {
		res, err := r.send(10)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if res.Method != "ed25519" || res.Key.ID != "agent-v2" || !res.Key.Has(ScopeIngest) {
			t.Fatalf("bad result %+v", res)
		}
		r.clock.add(61 * time.Second) // every request in a new epoch
	}
	latest, _ := r.store.Latest(context.Background(), "agent-v2")
	if latest.Epoch != 4 || len(r.agent.Pending()) != 0 {
		t.Fatalf("server latest epoch %d, agent pending %d", latest.Epoch, len(r.agent.Pending()))
	}
}

func TestClockCheckRunsBeforeAnySignatureWork(t *testing.T) {
	r := newRig(t)
	b := body(10)
	req := newReq(b)
	_ = r.agent.Sign(req, b, 1)
	req.Header.Set(HeaderSignature, "AAAA") // junk signature
	r.clock.add(31 * time.Second)           // client clock now 31 s behind
	_, _, err := r.v.Authenticate(context.Background(), req, b, 1)
	if errCode(err) != CodeStaleTimestamp {
		t.Fatalf("got %v, want %s", err, CodeStaleTimestamp)
	}
	if r.v.SignatureChecks() != 0 {
		t.Fatalf("%d signature checks for a request outside the clock window, want 0", r.v.SignatureChecks())
	}
	r2 := newRig(t)
	req2 := newReq(b)
	_ = r2.agent.Sign(req2, b, 1)
	r2.clock.add(30 * time.Second) // exactly on the edge: accepted
	if _, _, err := r2.v.Authenticate(context.Background(), req2, b, 1); err != nil {
		t.Fatalf("30 s skew must be accepted: %v", err)
	}
}

func TestStolenKeyCannotSignForClosedEpoch(t *testing.T) {
	r := newRig(t)
	for range 3 { // epochs 0, 1, 2 used; server knows 2
		if _, err := r.send(1); err != nil {
			t.Fatal(err)
		}
		r.clock.add(61 * time.Second)
	}
	if _, err := r.send(1); err != nil { // epoch 3 is live
		t.Fatal(err)
	}
	r.clock.add(6 * time.Second) // past the 5 s grace of epoch 2
	// The attacker steals the live state (epoch 3) and tries to sign as epoch 2.
	stolen, err := RestoreAgent(r.agent.State())
	if err != nil {
		t.Fatal(err)
	}
	stolen.Now = r.clock.now
	b := body(10)
	req := newReq(b)
	resignAs(stolen, req, b, 2) // claims epoch 2, signed with the only key the attacker has
	_, _, err = r.v.Authenticate(context.Background(), req, b, 1)
	if errCode(err) != CodeClosedEpoch {
		t.Fatalf("forging epoch 2 with epoch 3's key: got %v, want %s", err, CodeClosedEpoch)
	}
	// And within the grace window the signature still fails: epoch 3's key is not epoch 2's.
	r2 := newRig(t)
	_, _ = r2.send(1)
	r2.clock.add(61 * time.Second)
	_, _ = r2.send(1) // epoch 1 now; epoch 0 closed just now
	thief, _ := RestoreAgent(r2.agent.State())
	thief.Now = r2.clock.now
	req2 := newReq(b)
	resignAs(thief, req2, b, 0)
	_, _, err = r2.v.Authenticate(context.Background(), req2, b, 1)
	if errCode(err) != CodeBadSignature {
		t.Fatalf("epoch 0 claim signed by epoch 1's key inside the grace window: got %v, want %s", err, CodeBadSignature)
	}
	// The ratchet only runs forward: no key derived from the stolen seed is epoch 0's.
	s := mustHex(thief.State().Seed)
	for e := uint64(2); e < 1000; e++ {
		s, _ = NextSeed("agent-v2", e, s)
		if bytes.Equal(s, seed0) {
			t.Fatalf("epoch %d's seed equals epoch 0's", e)
		}
	}
}

// resignAs signs req as epoch e with whatever key a holds now.
func resignAs(a *Agent, req *http.Request, b []byte, e uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ts := req.Header.Get(HeaderTimestamp)
	if ts == "" {
		ts = itoa(a.Now().UnixMilli())
	}
	nonce := NewNonce()
	sts := EdStringToSign(a.id, e, req.Method, req.URL.RequestURI(), ts, nonce, req.Header.Get(HeaderIdempotency), b)
	req.Header.Set(HeaderAgent, a.id)
	req.Header.Set(HeaderEpoch, itoa(int64(e)))
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, b64(ed25519.Sign(a.priv, []byte(sts))))
}

func TestPreviousEpochHasFiveSecondGrace(t *testing.T) {
	r := newRig(t)
	_, _ = r.send(1) // epoch 0 opens at T
	r.clock.add(60 * time.Second)
	if _, err := r.send(1); err != nil { // rotates: epoch 1 stored, epoch 0 closed at T+60
		t.Fatal(err)
	}
	b := body(10)
	r.clock.add(3 * time.Second)
	inflight := newReq(b) // an epoch-0 request signed before the wipe, arriving late
	if err := signWithSeed(inflight, b, "agent-v2", 0, seed0, r.clock.now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.v.Authenticate(context.Background(), inflight, b, 1); err != nil {
		t.Fatalf("epoch 0 request 3 s after close must pass the grace window: %v", err)
	}
	r.clock.add(3 * time.Second)
	late := newReq(b)
	_ = signWithSeed(late, b, "agent-v2", 0, seed0, r.clock.now())
	if _, _, err := r.v.Authenticate(context.Background(), late, b, 1); errCode(err) != CodeClosedEpoch {
		t.Fatalf("epoch 0 request 6 s after close: got %v, want %s", err, CodeClosedEpoch)
	}
}

func signWithSeed(req *http.Request, b []byte, agent string, epoch uint64, seed []byte, now time.Time) error {
	a, err := NewAgent(agent, seed)
	if err != nil {
		return err
	}
	a.Now = func() time.Time { return now }
	a.epoch = epoch
	resignAs(a, req, b, epoch)
	return nil
}

func TestReplayedRequestRejected(t *testing.T) {
	r := newRig(t)
	b := body(10)
	req := newReq(b)
	_ = r.agent.Sign(req, b, 1)
	if _, _, err := r.v.Authenticate(context.Background(), req, b, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.v.Authenticate(context.Background(), req, b, 1); errCode(err) != CodeReplayedNonce {
		t.Fatalf("replay: got %v, want %s", err, CodeReplayedNonce)
	}
}

func TestTamperedBodyRejected(t *testing.T) {
	r := newRig(t)
	b := body(10)
	req := newReq(b)
	_ = r.agent.Sign(req, b, 1)
	if _, _, err := r.v.Authenticate(context.Background(), req, append(b, '!'), 1); errCode(err) != CodeBadSignature {
		t.Fatalf("got %v, want %s", err, CodeBadSignature)
	}
}

func TestEquivocationIsProvenAndRejected(t *testing.T) {
	r := newRig(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	// An attacker who stole epoch 0's seed BEFORE the rotation announces their own epoch 1.
	thief, _ := NewAgent("agent-v2", seed0)
	thief.Now = r.clock.now
	thief.seed = bytes.Repeat([]byte{9}, 32) // their own "next" seed: different key
	evilNext := PublicKeyForSeed(thief.seed)
	ann := Announcement{Epoch: 1, PublicKey: evilNext, OpenedAtMs: r.clock.now().UnixMilli()}
	ann.Signature = ed25519.Sign(ed25519.NewKeyFromSeed(seed0), announceMessage("agent-v2", 1, evilNext, ann.OpenedAtMs))
	if err := r.store.Advance(context.Background(), "agent-v2", []Announcement{ann}, r.clock.now()); err != nil {
		t.Fatal(err)
	}
	// The real agent rotates and announces its genuine epoch 1.
	r.clock.add(61 * time.Second)
	_, err := r.send(1)
	if errCode(err) != CodeEpochEquivocation {
		t.Fatalf("got %v, want %s", err, CodeEpochEquivocation)
	}
}

func TestEpochExpiredAndExhausted(t *testing.T) {
	r := newRig(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	// A client that does not rotate (forged agent clock) is refused after 70 s.
	stuck := newRig(t)
	stuck.agent.MaxAge = time.Hour
	_, _ = stuck.send(1)
	stuck.clock.add(71 * time.Second)
	if _, err := stuck.send(1); errCode(err) != CodeEpochExpired {
		t.Fatalf("got %v, want %s", err, CodeEpochExpired)
	}
	greedy := newRig(t)
	greedy.agent.MaxEvents = 1 << 30
	for range 200 {
		if _, err := greedy.send(500); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := greedy.send(1); errCode(err) != CodeEpochExhausted {
		t.Fatalf("got %v, want %s", err, CodeEpochExhausted)
	}
}

func TestUnknownEpochAndBadAnnouncement(t *testing.T) {
	r := newRig(t)
	b := body(10)
	req := newReq(b)
	_ = r.agent.Rotate()
	_ = r.agent.Sign(req, b, 1)
	req.Header.Del(HeaderAnnounce) // epoch 1 without its announcement
	if _, _, err := r.v.Authenticate(context.Background(), req, b, 1); errCode(err) != CodeUnknownEpoch {
		t.Fatalf("got %v, want %s", err, CodeUnknownEpoch)
	}
	req2 := newReq(b)
	_ = r.agent.Sign(req2, b, 1)
	p := r.agent.Pending()[0]
	p.PublicKey = PublicKeyForSeed(bytes.Repeat([]byte{1}, 32)) // swapped key, old signature
	req2.Header.Set(HeaderAnnounce, p.Encode())
	if _, _, err := r.v.Authenticate(context.Background(), req2, b, 1); errCode(err) != CodeBadAnnouncement {
		t.Fatalf("got %v, want %s", err, CodeBadAnnouncement)
	}
}

func TestAgentStateRoundTrip(t *testing.T) {
	r := newRig(t)
	_, _ = r.send(1)
	_ = r.agent.Rotate()
	st := r.agent.State()
	back, err := RestoreAgent(st)
	if err != nil {
		t.Fatal(err)
	}
	back.Now = r.clock.now
	if back.Epoch() != 1 || !back.PublicKey().Equal(r.agent.PublicKey()) || len(back.Pending()) != 1 {
		t.Fatal("restored agent differs")
	}
	r.agent = back
	if _, err := r.send(1); err != nil {
		t.Fatalf("restored agent rejected: %v", err)
	}
}

func TestParseAgents(t *testing.T) {
	pub := PublicKeyForSeed(seed0)
	raw := []byte(`{"keys":[],"agents":[{"id":"a1","public_key":"` + hexs(pub) + `","scopes":["ingest"]}]}`)
	as, err := ParseAgents(raw)
	if err != nil || len(as) != 1 || !as[0].Pub.Equal(pub) {
		t.Fatalf("ParseAgents: %v %+v", err, as)
	}
	if _, err := ParseAgents([]byte(`{"agents":[{"id":"a1","public_key":"abcd","scopes":["ingest"]}]}`)); err == nil {
		t.Fatal("short public key accepted")
	}
	if _, err := ParseAgents([]byte(`{"agents":[{"id":"a1","public_key":"` + hexs(pub) + `","scopes":["root"]}]}`)); err == nil {
		t.Fatal("unknown scope accepted")
	}
}

func itoa(n int64) string  { return strconv.FormatInt(n, 10) }
func b64(b []byte) string  { return base64.StdEncoding.EncodeToString(b) }
func hexs(b []byte) string { return hex.EncodeToString(b) }
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
