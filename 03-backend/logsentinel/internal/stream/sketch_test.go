package stream

import (
	"fmt"
	"math"
	"math/rand"
	"sort"
	"testing"
)

func TestTDigestP995MatchesExact(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	d := NewTDigest(100)
	xs := make([]float64, 1_000_000)
	for i := range xs {
		xs[i] = rng.ExpFloat64() * 20 // lateness, seconds (heavy right tail)
		d.Add(xs[i])
	}
	sort.Float64s(xs)
	for _, q := range []float64{0.5, 0.9, 0.99, 0.995} {
		exact := xs[int(q*float64(len(xs)))]
		got := d.Quantile(q)
		if rel := math.Abs(got-exact) / exact; rel > 0.01 {
			t.Fatalf("q=%v: digest %.3f, exact %.3f (%.2f%% off)", q, got, exact, rel*100)
		}
	}
	if c := d.Centroids(); c > 200 {
		t.Fatalf("%d centroids for 1,000,000 values: memory must not grow with the input", c)
	}
}

func zipfKeys(rng *rand.Rand, n, distinct int) []uint64 {
	z := rand.NewZipf(rng, 1.2, 1, uint64(distinct-1))
	out := make([]uint64, n)
	for i := range out {
		out[i] = hash64(fmt.Sprint("ip:", z.Uint64()))
	}
	return out
}

func TestCMSNeverUndercounts(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	keys := zipfKeys(rng, 300_000, 100_000)
	var c CMS
	exact := map[uint64]uint32{}
	for _, k := range keys {
		c.Add(k, 1)
		exact[k]++
	}
	var over float64
	for k, n := range exact {
		est := c.Estimate(k)
		if est < n {
			t.Fatalf("CMS undercounted: %d < %d", est, n)
		}
		over += float64(est - n)
	}
	t.Logf("mean overcount %.3f over %d keys", over/float64(len(exact)), len(exact))
}

// Space-Saving guarantees, checked against exact counts: every key with true
// count > N/k is tracked, and every tracked key's true count is within
// [Count-Err, Count]. The same must hold after merging summaries of parts.
func TestSpaceSavingGuaranteesAndMerge(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	const parts = 8
	exact := map[uint64]uint64{}
	var sums []Summary
	var n uint64
	for p := 0; p < parts; p++ {
		var c CMS
		ss := NewSpaceSaving(K)
		for _, k := range zipfKeys(rng, 50_000, 200_000) {
			ss.Offer(k, 1, c.Add(k, 1))
			exact[k]++
			n++
		}
		s := ss.Summary()
		check(t, fmt.Sprintf("part %d", p), s, nil)
		sums = append(sums, s)
	}
	m := Merge(K, sums...)
	check(t, "merged", m, exact)
	for k, c := range exact {
		if c > n/K {
			if up, _ := m.Lookup(k); up < c {
				t.Fatalf("heavy key (%d > N/k = %d) lost or undercounted after merge: upper %d", c, n/K, up)
			}
		}
	}
}

func check(t *testing.T, what string, s Summary, exact map[uint64]uint64) {
	t.Helper()
	if exact == nil {
		return
	}
	for _, e := range s.Entries {
		if c := exact[e.Key]; c > uint64(e.Count) || c < uint64(e.Count-e.Err) {
			t.Fatalf("%s: true count %d outside [%d, %d]", what, c, e.Count-e.Err, e.Count)
		}
	}
	for k, c := range exact {
		if up, _ := s.Lookup(k); c > up {
			t.Fatalf("%s: key with %d occurrences has upper bound %d", what, c, up)
		}
	}
}
