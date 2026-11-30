// Package hlc is a Hybrid Logical Clock (Kulkarni et al., 2014): physical
// milliseconds plus a logical counter. Timestamps never go backwards, even if
// the wall clock does, and they stay within MaxDrift of real time: a remote
// timestamp further ahead than that is refused instead of dragging the clock.
package hlc

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Timestamp orders events: by WallMs, then Logical.
type Timestamp struct {
	WallMs  int64  `json:"wall_ms"`
	Logical uint32 `json:"logical"`
}

// Before reports whether t is ordered before u.
func (t Timestamp) Before(u Timestamp) bool {
	return t.WallMs < u.WallMs || (t.WallMs == u.WallMs && t.Logical < u.Logical)
}

func (t Timestamp) String() string { return fmt.Sprintf("%d.%d", t.WallMs, t.Logical) }

// ErrDrift: a remote timestamp is too far ahead of this node's clock.
var ErrDrift = errors.New("hlc: remote timestamp beyond the drift bound")

// Clock is safe for concurrent use.
type Clock struct {
	Wall     func() time.Time
	MaxDrift time.Duration

	mu   sync.Mutex
	last Timestamp
}

// New returns a clock over time.Now with the given drift bound.
func New(maxDrift time.Duration) *Clock { return &Clock{Wall: time.Now, MaxDrift: maxDrift} }

// Now issues a timestamp for a local event.
func (c *Clock) Now() Timestamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	pt := c.Wall().UnixMilli()
	if pt > c.last.WallMs {
		c.last = Timestamp{WallMs: pt}
	} else {
		c.last.Logical++
	}
	return c.last
}

// Update merges a remote timestamp (on receipt of a message) and issues one
// ordered after both.
func (c *Clock) Update(remote Timestamp) (Timestamp, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pt := c.Wall().UnixMilli()
	if remote.WallMs-pt > c.MaxDrift.Milliseconds() {
		return c.last, ErrDrift
	}
	switch {
	case pt > c.last.WallMs && pt > remote.WallMs:
		c.last = Timestamp{WallMs: pt}
	case remote.WallMs > c.last.WallMs:
		c.last = Timestamp{WallMs: remote.WallMs, Logical: remote.Logical + 1}
	case c.last.WallMs > remote.WallMs:
		c.last.Logical++
	default: // equal wall parts
		c.last.Logical = max(c.last.Logical, remote.Logical) + 1
	}
	return c.last, nil
}

// Physical is the clock's physical time: never earlier than any timestamp it
// issued, so a wall clock stepping backwards cannot reopen a closed window.
func (c *Clock) Physical() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := c.Wall()
	if l := time.UnixMilli(c.last.WallMs); l.After(w) {
		return l
	}
	return w
}
