package sigauth

// Server side of the v2 Ed25519 ratchet (see ratchet.go).
//
// Order of checks, cheapest first:
//
//  1. headers present, agent enrolled
//  2. clock window |T_server - T_client| <= 30 s   (before ANY signature work:
//     a flood of stale or junk requests costs no Ed25519 verification)
//  3. epoch claimed is the latest, or the previous one within a 5 s grace
//     after it closed (in-flight requests); anything older is closed
//  4. announcement chain, then the request signature   (Ed25519)
//  5. new epochs stored (shared by all API nodes)
//  6. replay gate: agent+nonce must be new for 120 s (after the signature, so
//     unauthenticated callers cannot fill the gate or burn other nonces)
//  7. the epoch's age (60 s + 10 s grace) and event budget (100,000)

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Error codes added by v2.
const (
	CodeUnknownEpoch      = "unknown_epoch"
	CodeClosedEpoch       = "closed_epoch"
	CodeEpochExpired      = "epoch_expired"
	CodeEpochExhausted    = "epoch_exhausted"
	CodeBadAnnouncement   = "bad_announcement"
	CodeEpochEquivocation = "epoch_equivocation"
	CodeReplayUnavailable = "replay_gate_unavailable"
)

var (
	// ErrNotEnrolled: the agent has no epochs stored.
	ErrNotEnrolled = errors.New("agent not enrolled")
	// ErrEquivocation: an epoch already has a different public key. Two
	// different successors signed by the same key prove that key leaked.
	ErrEquivocation = errors.New("epoch already announced with a different key")
)

// AgentKey enrols an agent: its epoch-0 public key and scopes. No secret.
type AgentKey struct {
	ID        string            `json:"id"`
	PublicKey string            `json:"public_key"` // hex, 32 bytes
	Scopes    []Scope           `json:"scopes"`
	Pub       ed25519.PublicKey `json:"-"`
}

// ParseAgents reads the "agents" list of a keyring JSON document. A document
// without one yields no agents.
func ParseAgents(raw []byte) ([]AgentKey, error) {
	var f struct {
		Agents []AgentKey `json:"agents"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse agents: %w", err)
	}
	seen := map[string]bool{}
	for i := range f.Agents {
		a := &f.Agents[i]
		pub, err := hex.DecodeString(a.PublicKey)
		if a.ID == "" || err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("agent %q: id required and public_key must be 32 bytes of hex", a.ID)
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("agent %q listed twice", a.ID)
		}
		seen[a.ID] = true
		for _, s := range a.Scopes {
			if !knownScopes[s] {
				return nil, fmt.Errorf("agent %q: unknown scope %q", a.ID, s)
			}
		}
		a.Pub = pub
	}
	return f.Agents, nil
}

// EpochInfo is the server's record of one agent epoch.
type EpochInfo struct {
	Epoch     uint64
	PublicKey ed25519.PublicKey
	OpenedAt  time.Time // first request under this epoch; zero if unused
	ClosedAt  time.Time // when the next epoch was stored; zero while open
	Events    int64
}

// EpochStore is shared by all API nodes (PostgreSQL in the app).
type EpochStore interface {
	// Enroll makes sure epoch 0 exists with pub. A different stored epoch-0
	// key means the agent was re-enrolled: its old epochs are dropped.
	Enroll(ctx context.Context, agent string, pub ed25519.PublicKey) error
	// Latest returns the newest epoch (ErrNotEnrolled if none).
	Latest(ctx context.Context, agent string) (EpochInfo, error)
	// Get returns one epoch (ok false if unknown).
	Get(ctx context.Context, agent string, epoch uint64) (EpochInfo, bool, error)
	// Advance stores verified announcements in order and closes each
	// predecessor. Storing an epoch that exists with the same key is a no-op;
	// with a different key it is ErrEquivocation.
	Advance(ctx context.Context, agent string, anns []Announcement, now time.Time) error
	// Use opens the epoch if unused, adds events, and returns the epoch and
	// the agent's latest epoch number.
	Use(ctx context.Context, agent string, epoch uint64, events int, now time.Time) (EpochInfo, uint64, error)
}

// ReplayGate admits each id once within its validity window.
type ReplayGate interface {
	Admit(ctx context.Context, id string, now time.Time) (bool, error)
}

// EdVerifier authenticates v2 agent requests.
type EdVerifier struct {
	Epochs    EpochStore
	Replay    ReplayGate
	Now       func() time.Time // the HLC physical clock in the app
	Skew      time.Duration    // 30 s
	Grace     time.Duration    // previous epoch still accepted this long after it closed
	AgeGrace  time.Duration    // allowance on top of MaxAge for clock differences
	MaxAge    time.Duration
	MaxEvents int64
	MaxChain  int // announcements per request

	agents    map[string]AgentKey
	sigChecks atomic.Int64
}

// NewEdVerifier enrols agents in epochs and returns a verifier with the spec's limits.
func NewEdVerifier(ctx context.Context, agents []AgentKey, epochs EpochStore, replay ReplayGate, now func() time.Time) (*EdVerifier, error) {
	v := &EdVerifier{Epochs: epochs, Replay: replay, Now: now, Skew: 30 * time.Second, Grace: 5 * time.Second,
		AgeGrace: 10 * time.Second, MaxAge: EpochMaxAge, MaxEvents: EpochMaxEvents, MaxChain: 64, agents: map[string]AgentKey{}}
	for _, a := range agents {
		if err := epochs.Enroll(ctx, a.ID, a.Pub); err != nil {
			return nil, fmt.Errorf("enrol agent %q: %w", a.ID, err)
		}
		v.agents[a.ID] = a
	}
	return v, nil
}

// SignatureChecks counts Ed25519 verifications (request and announcements).
func (v *EdVerifier) SignatureChecks() int64 { return v.sigChecks.Load() }

// AgentIDs lists enrolled agents.
func (v *EdVerifier) AgentIDs() []string {
	out := make([]string, 0, len(v.agents))
	for id := range v.agents {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// IsEdRequest reports whether r carries v2 agent headers.
func IsEdRequest(r *http.Request) bool { return r.Header.Get(HeaderAgent) != "" }

// Authenticate checks a v2 request carrying `events` events. It returns the
// caller and the newest epoch the server knows for it (for X-LS-Known-Epoch).
func (v *EdVerifier) Authenticate(ctx context.Context, r *http.Request, body []byte, events int) (*Result, uint64, error) {
	agentID := r.Header.Get(HeaderAgent)
	epochS, ts := r.Header.Get(HeaderEpoch), r.Header.Get(HeaderTimestamp)
	nonce, sigS := r.Header.Get(HeaderNonce), r.Header.Get(HeaderSignature)
	if agentID == "" || epochS == "" || ts == "" || nonce == "" || sigS == "" {
		return nil, 0, fail(http.StatusUnauthorized, CodeMissingAuth, "v2 requests need agent, epoch, timestamp, nonce and signature headers")
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return nil, 0, fail(http.StatusUnauthorized, CodeMissingAuth, "nonce must be 16-128 chars")
	}
	ak, ok := v.agents[agentID]
	if !ok {
		return nil, 0, fail(http.StatusUnauthorized, CodeUnknownKey, "unknown agent")
	}
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return nil, 0, fail(http.StatusUnauthorized, CodeBadTimestamp, "timestamp must be unix milliseconds")
	}
	epoch, err := strconv.ParseUint(epochS, 10, 64)
	if err != nil {
		return nil, 0, fail(http.StatusUnauthorized, CodeUnknownEpoch, "epoch must be a non-negative integer")
	}

	// 2. Clock window, before any cryptography.
	now := v.Now()
	if d := now.Sub(time.UnixMilli(ms)); d > v.Skew || d < -v.Skew {
		return nil, 0, fail(http.StatusUnauthorized, CodeStaleTimestamp, "timestamp outside the allowed window of "+v.Skew.String())
	}

	// 3. Which key? Closed epochs are refused without signature work.
	latest, err := v.Epochs.Latest(ctx, agentID)
	if err != nil {
		return nil, 0, err
	}
	var pub ed25519.PublicKey
	switch {
	case epoch == latest.Epoch:
		pub = latest.PublicKey
	case epoch+1 == latest.Epoch:
		prev, ok, err := v.Epochs.Get(ctx, agentID, epoch)
		if err != nil {
			return nil, 0, err
		}
		if !ok || prev.ClosedAt.IsZero() || now.Sub(prev.ClosedAt) > v.Grace {
			return nil, latest.Epoch, fail(http.StatusUnauthorized, CodeClosedEpoch, fmt.Sprintf("epoch %d is closed (latest is %d)", epoch, latest.Epoch))
		}
		pub = prev.PublicKey
	case epoch < latest.Epoch:
		return nil, latest.Epoch, fail(http.StatusUnauthorized, CodeClosedEpoch, fmt.Sprintf("epoch %d is closed (latest is %d)", epoch, latest.Epoch))
	}

	// 4. Announcements extend the chain from the latest stored epoch.
	fresh, err := v.announcements(ctx, agentID, r.Header.Get(HeaderAnnounce), latest)
	if err != nil {
		return nil, latest.Epoch, err
	}
	if pub == nil {
		for _, a := range fresh {
			if a.Epoch == epoch {
				pub = a.PublicKey
			}
		}
	}
	if pub == nil {
		return nil, latest.Epoch, fail(http.StatusUnauthorized, CodeUnknownEpoch, fmt.Sprintf("epoch %d was never announced (latest is %d)", epoch, latest.Epoch))
	}
	sig, err := base64.StdEncoding.DecodeString(sigS)
	v.sigChecks.Add(1)
	sts := EdStringToSign(agentID, epoch, r.Method, r.URL.RequestURI(), ts, nonce, r.Header.Get(HeaderIdempotency), body)
	if err != nil || !ed25519.Verify(pub, []byte(sts), sig) {
		return nil, latest.Epoch, fail(http.StatusUnauthorized, CodeBadSignature, "signature does not match request")
	}

	// 5. Store new epochs (closes their predecessors).
	if len(fresh) > 0 {
		if err := v.Epochs.Advance(ctx, agentID, fresh, now); err != nil {
			if errors.Is(err, ErrEquivocation) {
				return nil, latest.Epoch, fail(http.StatusConflict, CodeEpochEquivocation, err.Error())
			}
			return nil, latest.Epoch, err
		}
	}

	// 6. Replay gate.
	okNonce, err := v.Replay.Admit(ctx, agentID+"/"+nonce, now)
	if err != nil {
		return nil, latest.Epoch, fail(http.StatusServiceUnavailable, CodeReplayUnavailable, "replay gate unavailable: "+err.Error())
	}
	if !okNonce {
		return nil, latest.Epoch, fail(http.StatusUnauthorized, CodeReplayedNonce, "nonce already used: request replay detected")
	}

	// 7. Epoch age and budget (and a concurrent rotation since step 3).
	info, newest, err := v.Epochs.Use(ctx, agentID, epoch, events, now)
	if err != nil {
		return nil, latest.Epoch, err
	}
	switch {
	case epoch+1 < newest || (epoch+1 == newest && (info.ClosedAt.IsZero() || now.Sub(info.ClosedAt) > v.Grace)):
		return nil, newest, fail(http.StatusUnauthorized, CodeClosedEpoch, fmt.Sprintf("epoch %d is closed (latest is %d)", epoch, newest))
	case now.Sub(info.OpenedAt) > v.MaxAge+v.AgeGrace:
		return nil, newest, fail(http.StatusUnauthorized, CodeEpochExpired, fmt.Sprintf("epoch %d is older than %s: rotate the key", epoch, v.MaxAge))
	case info.Events > v.MaxEvents:
		return nil, newest, fail(http.StatusUnauthorized, CodeEpochExhausted, fmt.Sprintf("epoch %d signed more than %d events: rotate the key", epoch, v.MaxEvents))
	}
	return &Result{Key: &Key{ID: agentID, Scopes: ak.Scopes}, Method: "ed25519", Epoch: epoch}, newest, nil
}

// announcements parses the header and returns the verified ones newer than
// latest, in order. Announcements for stored epochs are checked too: one that
// is validly signed but names a different key is proof of equivocation.
func (v *EdVerifier) announcements(ctx context.Context, agentID, header string, latest EpochInfo) ([]Announcement, error) {
	if header == "" {
		return nil, nil
	}
	parts := strings.Split(header, ",")
	if len(parts) > v.MaxChain {
		return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, fmt.Sprintf("at most %d announcements per request", v.MaxChain))
	}
	anns := make([]Announcement, 0, len(parts))
	for _, p := range parts {
		a, err := DecodeAnnouncement(p)
		if err != nil {
			return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, err.Error())
		}
		anns = append(anns, a)
	}
	sort.Slice(anns, func(i, j int) bool { return anns[i].Epoch < anns[j].Epoch })
	var fresh []Announcement
	prev := latest
	for _, a := range anns {
		if a.Epoch == 0 {
			return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, "epoch 0 is enrolled, not announced")
		}
		if a.Epoch <= latest.Epoch {
			stored, ok, err := v.Epochs.Get(ctx, agentID, a.Epoch)
			if err != nil {
				return nil, err
			}
			if !ok || stored.PublicKey.Equal(a.PublicKey) {
				continue // already known: nothing to do
			}
			before, ok, err := v.Epochs.Get(ctx, agentID, a.Epoch-1)
			if err != nil {
				return nil, err
			}
			v.sigChecks.Add(1)
			if ok && a.Verify(agentID, before.PublicKey) {
				return nil, fail(http.StatusConflict, CodeEpochEquivocation,
					fmt.Sprintf("epoch %d's key signed two different successors: epoch %d key is compromised", a.Epoch-1, a.Epoch-1))
			}
			return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, fmt.Sprintf("announcement for epoch %d does not verify", a.Epoch))
		}
		if a.Epoch != prev.Epoch+1 {
			return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, fmt.Sprintf("announcement chain skips from epoch %d to %d", prev.Epoch, a.Epoch))
		}
		v.sigChecks.Add(1)
		if !a.Verify(agentID, prev.PublicKey) {
			return nil, fail(http.StatusUnauthorized, CodeBadAnnouncement, fmt.Sprintf("announcement for epoch %d is not signed by epoch %d's key", a.Epoch, prev.Epoch))
		}
		fresh = append(fresh, a)
		prev = EpochInfo{Epoch: a.Epoch, PublicKey: a.PublicKey}
	}
	return fresh, nil
}

// ---- in-memory implementations (tests, single-process tools) ----------------

// MemEpochs is an in-memory EpochStore.
type MemEpochs struct {
	mu sync.Mutex
	m  map[string][]EpochInfo // index = epoch
}

func NewMemEpochs() *MemEpochs { return &MemEpochs{m: map[string][]EpochInfo{}} }

func (s *MemEpochs) Enroll(_ context.Context, agent string, pub ed25519.PublicKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if es := s.m[agent]; len(es) > 0 && es[0].PublicKey.Equal(pub) {
		return nil
	}
	s.m[agent] = []EpochInfo{{Epoch: 0, PublicKey: pub}}
	return nil
}

func (s *MemEpochs) Latest(_ context.Context, agent string) (EpochInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.m[agent]
	if len(es) == 0 {
		return EpochInfo{}, ErrNotEnrolled
	}
	return es[len(es)-1], nil
}

func (s *MemEpochs) Get(_ context.Context, agent string, epoch uint64) (EpochInfo, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.m[agent]
	if epoch >= uint64(len(es)) {
		return EpochInfo{}, false, nil
	}
	return es[epoch], true, nil
}

func (s *MemEpochs) Advance(_ context.Context, agent string, anns []Announcement, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range anns {
		es := s.m[agent]
		switch {
		case a.Epoch < uint64(len(es)):
			if !es[a.Epoch].PublicKey.Equal(a.PublicKey) {
				return ErrEquivocation
			}
		case a.Epoch == uint64(len(es)) && a.Epoch > 0:
			es[a.Epoch-1].ClosedAt = now
			s.m[agent] = append(es, EpochInfo{Epoch: a.Epoch, PublicKey: a.PublicKey})
		default:
			return fmt.Errorf("epoch %d does not follow %d", a.Epoch, len(es)-1)
		}
	}
	return nil
}

func (s *MemEpochs) Use(_ context.Context, agent string, epoch uint64, events int, now time.Time) (EpochInfo, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.m[agent]
	if epoch >= uint64(len(es)) {
		return EpochInfo{}, 0, fmt.Errorf("epoch %d unknown", epoch)
	}
	e := &es[epoch]
	if e.OpenedAt.IsZero() {
		e.OpenedAt = now
	}
	e.Events += int64(events)
	return *e, uint64(len(es) - 1), nil
}

// MemReplay is an in-process ReplayGate over NonceCache (one instance only).
type MemReplay struct{ c *NonceCache }

// NewMemReplay remembers ids for ttl (120 s in the spec).
func NewMemReplay(ttl time.Duration, capacity int) *MemReplay {
	return &MemReplay{c: NewNonceCache(ttl, capacity)}
}

func (m *MemReplay) Admit(_ context.Context, id string, now time.Time) (bool, error) {
	return m.c.Remember(id, now), nil
}

// Len is the number of remembered ids.
func (m *MemReplay) Len() int { return m.c.Len() }
