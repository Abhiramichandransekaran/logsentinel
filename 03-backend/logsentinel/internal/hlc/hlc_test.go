package hlc

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type wall struct {
	mu sync.Mutex
	t  time.Time
}

func (w *wall) now() time.Time      { w.mu.Lock(); defer w.mu.Unlock(); return w.t }
func (w *wall) set(t time.Time)     { w.mu.Lock(); w.t = t; w.mu.Unlock() }
func (w *wall) add(d time.Duration) { w.set(w.now().Add(d)) }

func newClock() (*Clock, *wall) {
	w := &wall{t: time.UnixMilli(1_764_000_000_000)}
	return &Clock{Wall: w.now, MaxDrift: 30 * time.Second}, w
}

func TestMonotonicWhenWallClockStepsBack(t *testing.T) {
	c, w := newClock()
	a := c.Now()
	w.add(-10 * time.Second) // NTP steps the clock back
	b := c.Now()
	if !a.Before(b) {
		t.Fatalf("%v not before %v after the wall clock stepped back", a, b)
	}
	if c.Physical().UnixMilli() != a.WallMs {
		t.Fatal("physical time must not go back with the wall clock")
	}
}

func TestUpdateOrdersAfterRemote(t *testing.T) {
	c, _ := newClock()
	local := c.Now()
	remote := Timestamp{WallMs: local.WallMs + 5000, Logical: 3}
	got, err := c.Update(remote)
	if err != nil {
		t.Fatal(err)
	}
	if !remote.Before(got) || !local.Before(got) {
		t.Fatalf("%v must follow %v and %v", got, local, remote)
	}
	if next := c.Now(); !got.Before(next) {
		t.Fatalf("Now %v after Update %v", next, got)
	}
}

func TestUpdateRefusesRemoteBeyondDrift(t *testing.T) {
	c, _ := newClock()
	before := c.Now()
	_, err := c.Update(Timestamp{WallMs: before.WallMs + 31_000})
	if !errors.Is(err, ErrDrift) {
		t.Fatalf("got %v, want ErrDrift", err)
	}
	if c.Physical().UnixMilli() != before.WallMs {
		t.Fatal("a refused remote timestamp must not move the clock")
	}
	if _, err := c.Update(Timestamp{WallMs: before.WallMs + 30_000}); err != nil {
		t.Fatalf("30 s ahead is within the bound: %v", err)
	}
}

func TestConcurrentTimestampsAreUnique(t *testing.T) {
	c, _ := newClock() // frozen wall clock: uniqueness comes from the counter
	var mu sync.Mutex
	seen := map[Timestamp]bool{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				ts := c.Now()
				mu.Lock()
				if seen[ts] {
					t.Errorf("duplicate %v", ts)
				}
				seen[ts] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
}
