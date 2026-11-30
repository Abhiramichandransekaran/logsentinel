// Package dst is the v2 deterministic simulation and chaos suite (section 6),
// modelled on FoundationDB's simulation: network, disk and clocks are
// simulated and every random choice comes from one seeded PRNG, so a seed
// replays the exact same run (same trace digest), and a failure is a seed
// you can rerun.
//
// What runs for real inside the simulation: the Module I storage engine
// (DiskTree, lock-free Appender, pagestore with parity) on a simulated disk
// that tears 512-byte sectors and flips bits; the Module II Ed25519 ratchet
// agents, verifier, epoch rules and replay gate; MMR proofs; the Module III
// stream engine. What is modelled: the log node's sequencing and
// write-ahead protocol (the same rules as internal/store, over the simulated
// disk instead of PostgreSQL and OS files) and the network between nodes.
package dst

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"time"
)

// Sim is a single-threaded discrete-event simulator.
type Sim struct {
	Seed  uint64
	Rng   *rand.Rand
	Now   time.Time
	q     events
	seq   uint64
	trace [32]byte
	Steps int
}

type simEvent struct {
	at  time.Time
	seq uint64
	f   func()
}

type events []simEvent

func (e events) Len() int { return len(e) }
func (e events) Less(i, j int) bool {
	return e[i].at.Before(e[j].at) || (e[i].at.Equal(e[j].at) && e[i].seq < e[j].seq)
}
func (e events) Swap(i, j int) { e[i], e[j] = e[j], e[i] }
func (e *events) Push(x any)   { *e = append(*e, x.(simEvent)) }
func (e *events) Pop() any     { x := (*e)[len(*e)-1]; *e = (*e)[:len(*e)-1]; return x }

// NewSim starts at a fixed instant (no wall clock anywhere).
func NewSim(seed uint64, stream uint64) *Sim {
	return &Sim{Seed: seed, Rng: rand.New(rand.NewPCG(seed, stream)), Now: time.Unix(1_796_000_000, 0).UTC()}
}

// After schedules f at Now+d. Ties run in scheduling order.
func (s *Sim) After(d time.Duration, f func()) {
	s.seq++
	heap.Push(&s.q, simEvent{at: s.Now.Add(d), seq: s.seq, f: f})
}

// Run executes events until the queue is empty or the deadline passes.
func (s *Sim) Run(deadline time.Time) {
	for s.q.Len() > 0 {
		ev := heap.Pop(&s.q).(simEvent)
		if ev.at.After(deadline) {
			return
		}
		s.Now = ev.at
		s.Steps++
		ev.f()
	}
}

// Tracef folds a line into the run's trace digest (determinism check).
func (s *Sim) Tracef(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	h := sha256.New()
	h.Write(s.trace[:])
	fmt.Fprintf(h, "%d|%s", s.Now.UnixNano(), line)
	copy(s.trace[:], h.Sum(nil))
}

// Digest identifies the run: equal seeds must give equal digests.
func (s *Sim) Digest() string { return hex.EncodeToString(s.trace[:8]) }

// Net is a simulated network: random delays, and partitions that drop
// messages on chosen directed links.
type Net struct {
	s        *Sim
	MinDelay time.Duration
	MaxDelay time.Duration
	blocked  map[[2]string]bool
	Dropped  int
}

func NewNet(s *Sim) *Net {
	return &Net{s: s, MinDelay: time.Millisecond, MaxDelay: 40 * time.Millisecond, blocked: map[[2]string]bool{}}
}

// Block drops messages from -> to until Heal.
func (n *Net) Block(from, to string) { n.blocked[[2]string{from, to}] = true }

// Heal removes every partition.
func (n *Net) Heal() { clear(n.blocked) }

// Send delivers f at the receiver after a random delay, unless the link is cut.
func (n *Net) Send(from, to string, f func()) {
	if n.blocked[[2]string{from, to}] {
		n.Dropped++
		n.s.Tracef("drop %s->%s", from, to)
		return
	}
	d := n.MinDelay + time.Duration(n.s.Rng.Int64N(int64(n.MaxDelay-n.MinDelay)))
	n.s.After(d, f)
}
