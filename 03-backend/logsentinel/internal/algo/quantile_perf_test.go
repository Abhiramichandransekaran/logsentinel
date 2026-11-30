package algo

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// perfStream builds n events with event times spread over [0, 1e9] ms and
// scores in [0, 1e9]. lateShare of them are delivered up to maxLate ms after
// their event time, so they arrive out of order. With shuffle set, arrival
// order is fully random instead.
func perfStream(n int, lateShare float64, maxLate int64, shuffle bool) (ts, vs []int64, ids []string) {
	rng := rand.New(rand.NewPCG(42, 4242))
	type ev struct {
		t, v, arrive int64
		id           string
	}
	evs := make([]ev, n)
	step := int64(1_000_000_000) / int64(n)
	for i := range evs {
		t := int64(i)*step + rng.Int64N(step)
		arrive := t
		if rng.Float64() < lateShare {
			arrive += rng.Int64N(maxLate + 1)
		}
		evs[i] = ev{t: t, v: rng.Int64N(1_000_000_001), arrive: arrive, id: fmt.Sprintf("ev-%07d", i)}
	}
	if shuffle {
		rng.Shuffle(len(evs), func(i, j int) { evs[i], evs[j] = evs[j], evs[i] })
	} else {
		slices.SortStableFunc(evs, func(a, b ev) int { return int(a.arrive - b.arrive) })
	}
	ts, vs, ids = make([]int64, n), make([]int64, n), make([]string, n)
	for i, e := range evs {
		ts[i], vs[i], ids[i] = e.t, e.v, e.id
	}
	return ts, vs, ids
}

func TestQuantileMillionUnderLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test skipped with -short")
	}
	const n = 1_000_000
	cases := []struct {
		name      string
		w, lag    int64
		lateShare float64
		shuffle   bool
	}{
		// The spec's production shape: 5-minute window, 5-minute lag,
		// 15% of events up to 15 minutes late.
		{"5min window, 15% up to 15min late", 300_000, 300_000, 0.15, false},
		// Worst case for memory: every event stays in the window, arrival
		// order fully random, so K reaches N.
		{"whole stream in window, random order", 1_000_000_000, 0, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ts, vs, ids := perfStream(n, c.lateShare, 900_000, c.shuffle)
			start := time.Now()
			out := slidingWindowQuantile(ts, vs, ids, c.w, c.lag)
			elapsed := time.Since(start)
			if len(out) != n {
				t.Fatalf("len(out) = %d, want %d", len(out), n)
			}
			peak := 0
			for _, s := range out {
				peak = max(peak, s.Active)
			}
			t.Logf("%d events in %v (%.0f ns/event), peak window size K = %d, final %+v",
				n, elapsed.Round(time.Millisecond), float64(elapsed.Nanoseconds())/n, peak, out[n-1])
			if elapsed > 1500*time.Millisecond {
				t.Fatalf("took %v, limit is 1.5s", elapsed)
			}
		})
	}
}

func BenchmarkQuantileWindowAdd(b *testing.B) {
	ts, vs, ids := perfStream(1_000_000, 0.15, 900_000, false)
	q := NewQuantileWindow(300_000, 300_000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j := i % len(ts)
		if j == 0 && i > 0 {
			b.StopTimer()
			q = NewQuantileWindow(300_000, 300_000)
			b.StartTimer()
		}
		if _, err := q.Add(ts[j], vs[j], ids[j]); err != nil {
			b.Fatal(err)
		}
	}
}
