package sigauth

// v2 Module II: forward-secure agent keys.
//
// An agent holds one Ed25519 key per epoch. Epoch i+1's seed is
//
//	K(i+1) = HKDF-SHA256(ikm = K(i), salt = epoch_salt(agent, i+1), info = "ed25519-seed")
//
// and K(i) is overwritten with zeros as soon as K(i+1) exists. HKDF is one-way,
// so whoever steals K(j) can derive every later key but never an earlier one:
// they cannot sign anything for an epoch the server has already closed.
//
// The server holds no agent secret, so it cannot derive public keys itself.
// Before wiping K(i) the agent signs an Announcement of epoch i+1's public key
// with K(i). Requests carry the announcements the server has not acknowledged
// yet (header X-LS-Announce); the server checks each against the key before it.

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	AlgorithmEd      = "LS2-ED25519"
	HeaderAgent      = "X-LS-Agent"
	HeaderEpoch      = "X-LS-Epoch"
	HeaderAnnounce   = "X-LS-Announce"
	HeaderKnownEpoch = "X-LS-Known-Epoch"

	EpochMaxAge    = 60 * time.Second // spec: a new key every 60 s ...
	EpochMaxEvents = 100_000          // ... or every 100,000 events

	epochSaltPrefix = "logsentinel/v2/epoch-salt"
	seedInfo        = "ed25519-seed"
	announceLen     = 8 + ed25519.PublicKeySize + 8 + ed25519.SignatureSize
)

func epochSalt(agentID string, epoch uint64) []byte {
	b := make([]byte, 0, len(epochSaltPrefix)+1+len(agentID)+8)
	b = append(b, epochSaltPrefix...)
	b = append(b, 0)
	b = append(b, agentID...)
	return binary.BigEndian.AppendUint64(b, epoch)
}

// NextSeed derives the seed of epoch next from the seed of epoch next-1.
func NextSeed(agentID string, next uint64, seed []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", ed25519.SeedSize)
	}
	return hkdf.Key(sha256.New, seed, epochSalt(agentID, next), seedInfo, ed25519.SeedSize)
}

// Announcement introduces an epoch's public key, signed by the previous epoch's key.
type Announcement struct {
	Epoch      uint64
	PublicKey  ed25519.PublicKey
	OpenedAtMs int64 // agent clock when the epoch was created (informational)
	Signature  []byte
}

func announceMessage(agentID string, epoch uint64, pub ed25519.PublicKey, openedAtMs int64) []byte {
	b := make([]byte, 0, 64+len(agentID))
	b = append(b, "LS2-ANNOUNCE\n"...)
	b = append(b, agentID...)
	b = append(b, '\n')
	b = binary.BigEndian.AppendUint64(b, epoch)
	b = append(b, pub...)
	return binary.BigEndian.AppendUint64(b, uint64(openedAtMs))
}

// Verify reports whether prev (the key of epoch a.Epoch-1) signed a.
func (a Announcement) Verify(agentID string, prev ed25519.PublicKey) bool {
	return len(prev) == ed25519.PublicKeySize && len(a.PublicKey) == ed25519.PublicKeySize &&
		ed25519.Verify(prev, announceMessage(agentID, a.Epoch, a.PublicKey, a.OpenedAtMs), a.Signature)
}

// Encode is the header form: base64url(epoch | public key | opened_at | signature).
func (a Announcement) Encode() string {
	b := make([]byte, 0, announceLen)
	b = binary.BigEndian.AppendUint64(b, a.Epoch)
	b = append(b, a.PublicKey...)
	b = binary.BigEndian.AppendUint64(b, uint64(a.OpenedAtMs))
	b = append(b, a.Signature...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeAnnouncement parses Encode's output.
func DecodeAnnouncement(s string) (Announcement, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != announceLen {
		return Announcement{}, errors.New("malformed announcement")
	}
	a := Announcement{Epoch: binary.BigEndian.Uint64(b[0:8])}
	a.PublicKey = ed25519.PublicKey(append([]byte(nil), b[8:40]...))
	a.OpenedAtMs = int64(binary.BigEndian.Uint64(b[40:48]))
	a.Signature = append([]byte(nil), b[48:]...)
	return a, nil
}

// EdStringToSign is what an epoch key signs for one request. It reuses the v1
// canonical request (method, path+query, timestamp, nonce, idempotency key,
// body hash) under a different algorithm name, plus the agent and epoch.
func EdStringToSign(agentID string, epoch uint64, method, requestURI, timestampMs, nonce, idempotencyKey string, body []byte) string {
	v1 := StringToSign(method, requestURI, timestampMs, nonce, idempotencyKey, body)
	return AlgorithmEd + "\n" + agentID + "\n" + strconv.FormatUint(epoch, 10) + "\n" + strings.TrimPrefix(v1, Algorithm+"\n")
}

// Agent is the client side of the ratchet. It is safe for concurrent use.
type Agent struct {
	Now       func() time.Time
	MaxAge    time.Duration
	MaxEvents int
	// OnChange, if set, receives the new state after every rotation or
	// acknowledgement (under the agent's lock), e.g. to persist it.
	OnChange func(AgentState)

	mu       sync.Mutex
	id       string
	epoch    uint64
	seed     []byte
	priv     ed25519.PrivateKey
	firstUse time.Time // zero until the epoch signs its first request
	events   int
	pending  []Announcement
}

// NewAgent starts at epoch 0 with seed0 (its public key is what gets enrolled).
func NewAgent(id string, seed0 []byte) (*Agent, error) {
	if len(seed0) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed must be %d bytes", ed25519.SeedSize)
	}
	seed := append([]byte(nil), seed0...)
	return &Agent{Now: time.Now, MaxAge: EpochMaxAge, MaxEvents: EpochMaxEvents,
		id: id, seed: seed, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// PublicKeyForSeed returns the Ed25519 public key of a seed (used to enrol epoch 0).
func PublicKeyForSeed(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

// ID is the agent id.
func (a *Agent) ID() string { return a.id }

// Epoch is the current epoch.
func (a *Agent) Epoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.epoch
}

// PublicKey is the current epoch's public key.
func (a *Agent) PublicKey() ed25519.PublicKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.priv.Public().(ed25519.PublicKey)
}

// Pending lists announcements the server has not acknowledged.
func (a *Agent) Pending() []Announcement {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Announcement(nil), a.pending...)
}

// Sign signs req (whose body is exactly body) as carrying `events` events,
// rotating first if the current epoch is 60 s old or would pass 100,000 events.
func (a *Agent) Sign(req *http.Request, body []byte, events int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	if !a.firstUse.IsZero() && (now.Sub(a.firstUse) >= a.MaxAge || a.events+events > a.MaxEvents) {
		if err := a.rotate(now); err != nil {
			return err
		}
	}
	if a.firstUse.IsZero() {
		a.firstUse = now
	}
	a.events += events
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	nonce := NewNonce()
	sts := EdStringToSign(a.id, a.epoch, req.Method, req.URL.RequestURI(), ts, nonce, req.Header.Get(HeaderIdempotency), body)
	req.Header.Set(HeaderAgent, a.id)
	req.Header.Set(HeaderEpoch, strconv.FormatUint(a.epoch, 10))
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(ed25519.Sign(a.priv, []byte(sts))))
	req.Header.Del(HeaderAnnounce)
	if len(a.pending) > 0 {
		enc := make([]string, len(a.pending))
		for i, p := range a.pending {
			enc[i] = p.Encode()
		}
		req.Header.Set(HeaderAnnounce, strings.Join(enc, ","))
	}
	return nil
}

// rotate moves to the next epoch and wipes the old key. Caller holds mu.
func (a *Agent) rotate(now time.Time) error {
	next, err := NextSeed(a.id, a.epoch+1, a.seed)
	if err != nil {
		return err
	}
	nextPriv := ed25519.NewKeyFromSeed(next)
	ann := Announcement{Epoch: a.epoch + 1, PublicKey: nextPriv.Public().(ed25519.PublicKey), OpenedAtMs: now.UnixMilli()}
	ann.Signature = ed25519.Sign(a.priv, announceMessage(a.id, ann.Epoch, ann.PublicKey, ann.OpenedAtMs))
	zero(a.seed)
	zero(a.priv)
	a.seed, a.priv = next, nextPriv
	a.epoch++
	a.firstUse, a.events = time.Time{}, 0
	a.pending = append(a.pending, ann)
	a.changed()
	return nil
}

// Rotate forces a rotation now (e.g. on suspicion of compromise).
func (a *Agent) Rotate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rotate(a.Now())
}

// Acknowledge drops announcements for epochs the server reports it knows.
func (a *Agent) Acknowledge(known uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := a.pending[:0]
	for _, p := range a.pending {
		if p.Epoch > known {
			keep = append(keep, p)
		}
	}
	if len(keep) != len(a.pending) {
		a.pending = keep
		a.changed()
	}
}

func (a *Agent) changed() {
	if a.OnChange != nil {
		a.OnChange(a.state())
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// AgentState is what an agent persists between runs: the current seed only.
type AgentState struct {
	ID         string   `json:"id"`
	Epoch      uint64   `json:"epoch"`
	Seed       string   `json:"seed"`
	FirstUseMs int64    `json:"first_use_ms,omitempty"`
	Events     int      `json:"events"`
	Pending    []string `json:"pending,omitempty"`
}

// State snapshots the agent.
func (a *Agent) State() AgentState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state()
}

func (a *Agent) state() AgentState {
	st := AgentState{ID: a.id, Epoch: a.epoch, Seed: hex.EncodeToString(a.seed), Events: a.events}
	if !a.firstUse.IsZero() {
		st.FirstUseMs = a.firstUse.UnixMilli()
	}
	for _, p := range a.pending {
		st.Pending = append(st.Pending, p.Encode())
	}
	return st
}

// RestoreAgent rebuilds an agent from State.
func RestoreAgent(st AgentState) (*Agent, error) {
	seed, err := hex.DecodeString(st.Seed)
	if err != nil {
		return nil, fmt.Errorf("agent state: bad seed: %w", err)
	}
	a, err := NewAgent(st.ID, seed)
	zero(seed)
	if err != nil {
		return nil, err
	}
	a.epoch, a.events = st.Epoch, st.Events
	if st.FirstUseMs != 0 {
		a.firstUse = time.UnixMilli(st.FirstUseMs)
	}
	for _, s := range st.Pending {
		p, err := DecodeAnnouncement(s)
		if err != nil {
			return nil, fmt.Errorf("agent state: %w", err)
		}
		a.pending = append(a.pending, p)
	}
	return a, nil
}
