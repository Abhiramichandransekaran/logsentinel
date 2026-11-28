package algo

import (
	"container/heap"
	"sort"
)

// MergeK merges k individually sorted slices into one sorted slice using a
// min-heap of size k: O(N log k). Ties keep stream order (stable by list index).
//
// LogSentinel uses it to merge per-stream, per-segment chronological logs
// into one global incident timeline without a global sort.
func MergeK[T any](lists [][]T, less func(a, b T) bool) []T {
	total := 0
	for _, l := range lists {
		total += len(l)
	}
	out := make([]T, 0, total)
	h := &cursorHeap[T]{less: less}
	for i, l := range lists {
		if len(l) > 0 {
			h.items = append(h.items, cursor{list: i})
		}
	}
	h.lists = lists
	heap.Init(h)
	for h.Len() > 0 {
		c := h.items[0]
		out = append(out, lists[c.list][c.pos])
		if c.pos+1 < len(lists[c.list]) {
			h.items[0].pos++
			heap.Fix(h, 0)
		} else {
			heap.Pop(h)
		}
	}
	return out
}

type cursor struct{ list, pos int }

type cursorHeap[T any] struct {
	items []cursor
	lists [][]T
	less  func(a, b T) bool
}

func (h *cursorHeap[T]) Len() int { return len(h.items) }
func (h *cursorHeap[T]) Less(i, j int) bool {
	a, b := h.items[i], h.items[j]
	va, vb := h.lists[a.list][a.pos], h.lists[b.list][b.pos]
	if h.less(va, vb) {
		return true
	}
	if h.less(vb, va) {
		return false
	}
	return a.list < b.list
}
func (h *cursorHeap[T]) Swap(i, j int) { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *cursorHeap[T]) Push(x any)    { h.items = append(h.items, x.(cursor)) }
func (h *cursorHeap[T]) Pop() any {
	x := h.items[len(h.items)-1]
	h.items = h.items[:len(h.items)-1]
	return x
}

// Interval is a closed time range [Start, End] (unix millis in the app).
type Interval struct {
	Start, End int64
	Label      string
}

// Overlaps reports whether a and b share at least one instant.
func (a Interval) Overlaps(b Interval) bool { return a.Start <= b.End && b.Start <= a.End }

// MergeIntervals collapses overlapping intervals (LeetCode 56). Labels of
// merged intervals are joined.
func MergeIntervals(in []Interval) []Interval {
	if len(in) == 0 {
		return nil
	}
	s := append([]Interval(nil), in...)
	sort.Slice(s, func(i, j int) bool { return s[i].Start < s[j].Start })
	out := []Interval{s[0]}
	for _, iv := range s[1:] {
		last := &out[len(out)-1]
		if iv.Start <= last.End {
			last.End = max(last.End, iv.End)
			if iv.Label != "" && iv.Label != last.Label {
				last.Label += ", " + iv.Label
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

// Intersections returns every overlapping pair between two interval lists
// (LeetCode 986 generalised to report pairs). Both inputs are sorted by Start
// internally. A sweep keeps the cost at O((n+m) log(n+m) + pairs).
func Intersections(a, b []Interval) []Pair {
	type ev struct {
		iv   Interval
		side int
		idx  int
	}
	evs := make([]ev, 0, len(a)+len(b))
	for i, x := range a {
		evs = append(evs, ev{x, 0, i})
	}
	for i, x := range b {
		evs = append(evs, ev{x, 1, i})
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].iv.Start < evs[j].iv.Start })
	var active [2][]ev
	var out []Pair
	for _, e := range evs {
		// drop intervals that ended before this one starts
		for s := 0; s < 2; s++ {
			kept := active[s][:0]
			for _, x := range active[s] {
				if x.iv.End >= e.iv.Start {
					kept = append(kept, x)
				}
			}
			active[s] = kept
		}
		for _, o := range active[1-e.side] {
			p := Pair{Overlap: Interval{Start: max(o.iv.Start, e.iv.Start), End: min(o.iv.End, e.iv.End)}}
			if e.side == 0 {
				p.A, p.B = e.idx, o.idx
			} else {
				p.A, p.B = o.idx, e.idx
			}
			out = append(out, p)
		}
		active[e.side] = append(active[e.side], e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].A != out[j].A {
			return out[i].A < out[j].A
		}
		return out[i].B < out[j].B
	})
	return out
}

// Pair links interval a[A] with b[B] and their common sub-range.
type Pair struct {
	A, B    int
	Overlap Interval
}
