package algo

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// qEvent is one arrival as the brute-force oracle sees it.
type qEvent struct {
	t, v int64
	id   string
}

var emptyStats = WindowStats{Max: -1, Median: -1, Above: 0, Active: 0}

// bruteWindowStats recomputes the answer from scratch: filter every event
// seen so far into [maxT-lag-w, maxT-lag], sort by score, read the answer.
// maxT is the largest timestamp ever seen (retractions do not lower it).
func bruteWindowStats(evs []qEvent, maxT, w, lag int64) WindowStats {
	hi := maxT - lag
	lo := hi - w
	var vs []int64
	for _, e := range evs {
		if e.t >= lo && e.t <= hi {
			vs = append(vs, e.v)
		}
	}
	if len(vs) == 0 {
		return emptyStats
	}
	slices.Sort(vs)
	med := vs[(len(vs)-1)/2]
	above := 0
	for _, v := range vs {
		if v > 2*med {
			above++
		}
	}
	return WindowStats{Max: vs[len(vs)-1], Median: med, Above: above, Active: len(vs)}
}

// live is the number of events the window still remembers (pending + active).
func (q *QuantileWindow) live() int { return q.idN }

func mustAdd(t *testing.T, q *QuantileWindow, ts, v int64, id string) WindowStats {
	t.Helper()
	s, err := q.Add(ts, v, id)
	if err != nil {
		t.Fatalf("Add(%d,%d,%q): %v", ts, v, id, err)
	}
	return s
}

func TestWindowExampleFromSpecDoc(t *testing.T) {
	q := NewQuantileWindow(10, 0)
	want := []WindowStats{{40, 40, 0, 1}, {40, 10, 1, 2}, {90, 40, 1, 3}}
	for i, e := range []qEvent{{5, 40, "a"}, {12, 10, "b"}, {3, 90, "c"}} {
		if got := mustAdd(t, q, e.t, e.v, e.id); got != want[i] {
			t.Fatalf("after %q: got %+v, want %+v", e.id, got, want[i])
		}
	}
}

func TestWindowAgainstBruteForce(t *testing.T) {
	for _, w := range []int64{0, 50, 1000} {
		for _, lag := range []int64{0, 30, 400} {
			for seed := uint64(1); seed <= 200; seed++ {
				rng := rand.New(rand.NewPCG(seed, uint64(w*1000+lag)))
				q := NewQuantileWindow(w, lag)
				var seen []qEvent
				var maxT int64 = -1
				for i := 0; i < 300; i++ {
					e := qEvent{t: rng.Int64N(5001), v: rng.Int64N(1_000_000_001), id: fmt.Sprintf("e%d", i)}
					seen = append(seen, e)
					maxT = max(maxT, e.t)
					got := mustAdd(t, q, e.t, e.v, e.id)
					if want := bruteWindowStats(seen, maxT, w, lag); got != want {
						t.Fatalf("W=%d L=%d seed=%d arrival %d (t=%d): got %+v, want %+v", w, lag, seed, i, e.t, got, want)
					}
				}
			}
		}
	}
}

func TestWindowTies(t *testing.T) {
	q := NewQuantileWindow(0, 0)
	var got WindowStats
	for i := 0; i < 50; i++ {
		got = mustAdd(t, q, 100, 7, fmt.Sprintf("tie%d", i))
	}
	if want := (WindowStats{7, 7, 0, 50}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestWindowBoundaries(t *testing.T) {
	q := NewQuantileWindow(10, 0)
	mustAdd(t, q, 20, 1, "x")       // Wmax = 20, window [10, 20]
	mustAdd(t, q, 10, 2, "lo")      // exactly on the lower edge: active
	s := mustAdd(t, q, 9, 3, "out") // one below: dropped
	if s.Active != 2 {
		t.Fatalf("Active = %d, want 2 (x and lo)", s.Active)
	}
	if q.live() != 2 {
		t.Fatalf("live = %d, want 2: a too-late event must not be stored", q.live())
	}
}

func TestWindowWatermarkJump(t *testing.T) {
	q := NewQuantileWindow(10, 0)
	for i := 0; i < 1000; i++ {
		mustAdd(t, q, int64(i), int64(i), fmt.Sprintf("e%d", i))
	}
	got := mustAdd(t, q, 1_000_000_000, 5, "far")
	if want := (WindowStats{5, 5, 0, 1}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if q.live() != 1 {
		t.Fatalf("live = %d, want 1: expired events must be freed", q.live())
	}
}

func TestWindowDegenerateParams(t *testing.T) {
	t.Run("lag larger than every timestamp", func(t *testing.T) {
		q := NewQuantileWindow(100, 1_000_000_000)
		for i := 0; i <= 1000; i += 10 {
			if got := mustAdd(t, q, int64(i), 9, fmt.Sprintf("e%d", i)); got != emptyStats {
				t.Fatalf("t=%d: got %+v, want empty %+v", i, got, emptyStats)
			}
		}
	})
	t.Run("zero-width window", func(t *testing.T) {
		q := NewQuantileWindow(0, 0)
		mustAdd(t, q, 5, 1, "a")
		mustAdd(t, q, 5, 2, "b")
		mustAdd(t, q, 3, 3, "c") // older than Wmax=5: dropped
		got := mustAdd(t, q, 7, 4, "d")
		if want := (WindowStats{4, 4, 0, 1}); got != want {
			t.Fatalf("got %+v, want %+v (only t == Wmax counts)", got, want)
		}
	})
}

func TestRetractActivePendingUnknown(t *testing.T) {
	q := NewQuantileWindow(100, 50)
	mustAdd(t, q, 100, 10, "a")
	mustAdd(t, q, 120, 20, "b")
	mustAdd(t, q, 200, 30, "c") // Wmax = 150, window [50, 150]: a, b active; c pending
	got, ok := q.Retract("b")
	if want := (WindowStats{10, 10, 0, 1}); !ok || got != want {
		t.Fatalf("Retract(b) = %+v,%v want %+v,true", got, ok, want)
	}
	if _, ok := q.Retract("c"); !ok {
		t.Fatal("Retract(c) of a pending event returned false")
	}
	// Wmax = 250, window [150, 250]: c would have entered had it not been retracted.
	if got := mustAdd(t, q, 300, 1, "d"); got.Active != 0 {
		t.Fatalf("after d: Active = %d, want 0 (a expired, b and c retracted, d pending)", got.Active)
	}
	if _, ok := q.Retract("zzz"); ok {
		t.Fatal("Retract of an unknown id returned true")
	}
	if q.live() != 1 {
		t.Fatalf("live = %d, want 1 (only d)", q.live())
	}
}

func TestRetractDoesNotRewindWatermark(t *testing.T) {
	q := NewQuantileWindow(10, 0)
	mustAdd(t, q, 5, 1, "a")
	mustAdd(t, q, 50, 2, "b") // Wmax = 50: a expires
	got, ok := q.Retract("b")
	if !ok || got != emptyStats {
		t.Fatalf("Retract(b) = %+v,%v want %+v,true (Wmax stays 50, a stays expired)", got, ok, emptyStats)
	}
}

func TestWindowRetractAgainstBruteForce(t *testing.T) {
	for _, lag := range []int64{0, 30, 400} {
		for seed := uint64(1); seed <= 200; seed++ {
			rng := rand.New(rand.NewPCG(seed, uint64(lag)+7))
			const w = 1000
			q := NewQuantileWindow(w, lag)
			var seen []qEvent
			var maxT int64 = -1
			for i := 0; i < 300; i++ {
				var got WindowStats
				if len(seen) > 0 && rng.IntN(5) == 0 { // 20%: retract a random earlier id
					j := rng.IntN(len(seen))
					got, _ = q.Retract(seen[j].id)
					seen = slices.Delete(seen, j, j+1)
				} else {
					e := qEvent{t: rng.Int64N(5001), v: rng.Int64N(1_000_000_001), id: fmt.Sprintf("e%d", i)}
					seen = append(seen, e)
					maxT = max(maxT, e.t)
					got = mustAdd(t, q, e.t, e.v, e.id)
				}
				if want := bruteWindowStats(seen, maxT, w, lag); got != want {
					t.Fatalf("L=%d seed=%d op %d: got %+v, want %+v", lag, seed, i, got, want)
				}
			}
		}
	}
}

func TestWindowRejectsOutOfRangeScore(t *testing.T) {
	q := NewQuantileWindow(100, 0)
	before := mustAdd(t, q, 50, 1_000_000_000, "top") // the spec's upper bound is allowed
	for _, v := range []int64{-1, 1_000_000_001} {
		got, err := q.Add(60, v, fmt.Sprintf("bad%d", v))
		if !errors.Is(err, ErrOutOfRange) {
			t.Fatalf("Add(v=%d): err = %v, want ErrOutOfRange", v, err)
		}
		if got != before || q.live() != 1 {
			t.Fatalf("Add(v=%d) changed state: %+v, live %d", v, got, q.live())
		}
	}
}

// heapEntries counts entries in both time heaps, stale ones included.
func (q *QuantileWindow) heapEntries() int { return len(q.pendingH) + len(q.activeH) }

func TestHeapsStayBoundedUnderRetractChurn(t *testing.T) {
	q := NewQuantileWindow(1_000_000, 500)
	for i := 0; i < 10; i++ {
		mustAdd(t, q, 1000+int64(i), 5, fmt.Sprintf("keep%d", i))
	}
	for i := 0; i < 10_000; i++ {
		// Alternate an active event (t=100) and a pending one (t=1500: once
		// maxT is 1500, Wmax = 1000 < 1500), retracting each right away.
		ts := int64(100)
		if i%2 == 0 {
			ts = 1500
		}
		id := fmt.Sprintf("churn%d", i)
		mustAdd(t, q, ts, int64(i), id)
		if _, ok := q.Retract(id); !ok {
			t.Fatalf("Retract(%s) returned false", id)
		}
		if h, live := q.heapEntries(), q.live(); h > 2*live+2 {
			t.Fatalf("op %d: %d heap entries for %d live events: stale entries are not compacted", i, h, live)
		}
	}
}

func TestWindowIDReusableAfterExpiry(t *testing.T) {
	q := NewQuantileWindow(10, 0)
	mustAdd(t, q, 0, 1, "x")
	mustAdd(t, q, 100, 2, "y") // Wmax = 100: x expires and its id is forgotten
	if got := mustAdd(t, q, 95, 3, "x"); got.Active != 2 {
		t.Fatalf("Active = %d, want 2 (y and the new x)", got.Active)
	}
}

// TestIDIndexAllCollide forces every id to the same hash so lookups, inserts
// and deletes all walk one long probe chain, then repeats the retraction
// cross-check against brute force.
func TestIDIndexAllCollide(t *testing.T) {
	for seed := uint64(1); seed <= 30; seed++ {
		rng := rand.New(rand.NewPCG(seed, 3))
		const w, lag = 1000, 30
		q := NewQuantileWindow(w, lag)
		q.hashID = func(string) uint64 { return 42 }
		var seen []qEvent
		var maxT int64 = -1
		for i := 0; i < 300; i++ {
			var got WindowStats
			if len(seen) > 0 && rng.IntN(4) == 0 {
				j := rng.IntN(len(seen))
				got, _ = q.Retract(seen[j].id)
				seen = slices.Delete(seen, j, j+1)
			} else {
				e := qEvent{t: rng.Int64N(5001), v: rng.Int64N(MaxScore + 1), id: fmt.Sprintf("e%d", i)}
				seen = append(seen, e)
				maxT = max(maxT, e.t)
				got = mustAdd(t, q, e.t, e.v, e.id)
				if _, err := q.Add(e.t, e.v, e.id); e.t >= maxT-lag-w && !errors.Is(err, ErrDuplicateID) {
					t.Fatalf("seed %d op %d: re-adding live id %q: err = %v, want ErrDuplicateID", seed, i, e.id, err)
				}
			}
			if want := bruteWindowStats(seen, maxT, w, lag); got != want {
				t.Fatalf("seed %d op %d: got %+v, want %+v", seed, i, got, want)
			}
		}
	}
}

func TestWindowDuplicateID(t *testing.T) {
	q := NewQuantileWindow(100, 0)
	before := mustAdd(t, q, 50, 10, "dup")
	after, err := q.Add(60, 99, "dup")
	if !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("err = %v, want ErrDuplicateID", err)
	}
	if after != before || q.Stats() != before {
		t.Fatalf("stats changed on rejected duplicate: before %+v, after %+v, Stats %+v", before, after, q.Stats())
	}
}
