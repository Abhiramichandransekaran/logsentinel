// Package stream is v2 Module III: an out-of-order streaming anomaly engine in
// bounded memory: an event-time lateness watermark (t-Digest), heavy-hitter
// spike tracking (Count-Min Sketch + Space-Saving over 1-second buckets in a
// segment tree) and multi-stage kill-chain automata. Standard library only.
package stream

import (
	"math"
	"sort"
)

// TDigest is a merging t-Digest (Dunning & Ertl): a quantile sketch whose
// size depends on the compression, not on how many values it has seen.
// Accuracy is best at the tails, which is where P99.5 lives.
type TDigest struct {
	compression float64
	means       []float64
	weights     []float64
	total       float64
	buf         []float64 // unmerged values
	min, max    float64
}

// NewTDigest returns a digest with the given compression (100 is typical).
func NewTDigest(compression float64) *TDigest {
	return &TDigest{compression: compression, buf: make([]float64, 0, int(compression)*8), min: math.Inf(1), max: math.Inf(-1)}
}

// Add records one value.
func (t *TDigest) Add(x float64) {
	t.buf = append(t.buf, x)
	if x < t.min {
		t.min = x
	}
	if x > t.max {
		t.max = x
	}
	if len(t.buf) == cap(t.buf) {
		t.merge()
	}
}

// Count is the number of values seen.
func (t *TDigest) Count() float64 { return t.total + float64(len(t.buf)) }

// merge folds the buffer into the centroids with the k1 scale function:
// a centroid may grow only while it spans at most one unit of
// k(q) = compression/(2 pi) * asin(2q - 1).
func (t *TDigest) merge() {
	if len(t.buf) == 0 {
		return
	}
	sort.Float64s(t.buf)
	n := len(t.means) + len(t.buf)
	means := make([]float64, 0, n)
	weights := make([]float64, 0, n)
	total := t.total + float64(len(t.buf))
	// Two sorted inputs: centroids and buffered points (weight 1).
	i, j := 0, 0
	next := func() (float64, float64) {
		if j >= len(t.buf) || (i < len(t.means) && t.means[i] < t.buf[j]) {
			i++
			return t.means[i-1], t.weights[i-1]
		}
		j++
		return t.buf[j-1], 1
	}
	k := func(q float64) float64 { return t.compression / (2 * math.Pi) * math.Asin(2*q-1) }
	m, w := next()
	soFar := 0.0
	kLimit := k(0) + 1
	for c := 1; c < n; c++ {
		xm, xw := next()
		q := (soFar + w + xw) / total
		if k(q) <= kLimit {
			m += (xm - m) * xw / (w + xw)
			w += xw
			continue
		}
		means, weights = append(means, m), append(weights, w)
		soFar += w
		kLimit = k(soFar/total) + 1
		m, w = xm, xw
	}
	means, weights = append(means, m), append(weights, w)
	t.means, t.weights, t.total, t.buf = means, weights, total, t.buf[:0]
}

// Quantile returns the estimated q-quantile (0 <= q <= 1).
func (t *TDigest) Quantile(q float64) float64 {
	t.merge()
	if len(t.means) == 0 {
		return 0
	}
	if len(t.means) == 1 {
		return t.means[0]
	}
	target := q * t.total
	cum := 0.0
	for i := range t.means {
		w := t.weights[i]
		if cum+w >= target {
			// interpolate between neighbouring centroid centres
			mid := cum + w/2
			if target < mid {
				if i == 0 {
					return t.min + (t.means[0]-t.min)*target/mid
				}
				prevMid := cum - t.weights[i-1]/2
				return t.means[i-1] + (t.means[i]-t.means[i-1])*(target-prevMid)/(mid-prevMid)
			}
			if i == len(t.means)-1 {
				return t.means[i] + (t.max-t.means[i])*(target-mid)/(t.total-mid)
			}
			nextMid := cum + w + t.weights[i+1]/2
			return t.means[i] + (t.means[i+1]-t.means[i])*(target-mid)/(nextMid-mid)
		}
		cum += w
	}
	return t.max
}

// Centroids is the current number of centroids (memory is O(compression)).
func (t *TDigest) Centroids() int { t.merge(); return len(t.means) }
