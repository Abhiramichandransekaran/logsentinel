package stream

import (
	"container/heap"
	"sort"
)

// hash64 is FNV-1a with a final avalanche (splitmix64): fast, deterministic
// across runs (no random seed), and good enough to spread sketch rows.
func hash64(s string) uint64 { return hashKey("", s) }

// hashKey is hash64(prefix + s) without building the string.
func hashKey(prefix, s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(prefix); i++ {
		h ^= uint64(prefix[i])
		h *= 1099511628211
	}
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	return h ^ h>>31
}

// CMS is a Count-Min Sketch: 4 rows x 2^16 counters (the spec's sizes), 1 MiB.
// Estimates never undercount; with conservative update they overcount less.
type CMS struct {
	rows [4][1 << 16]uint32
}

func cmsIdx(h uint64, r int) uint32 {
	h1, h2 := uint32(h), uint32(h>>32)|1
	return (h1 + uint32(r)*h2) & (1<<16 - 1)
}

// Add adds n to key hash h (conservative update) and returns the new estimate.
func (c *CMS) Add(h uint64, n uint32) uint32 {
	est := c.Estimate(h) + n
	for r := range c.rows {
		if p := &c.rows[r][cmsIdx(h, r)]; *p < est {
			*p = est
		}
	}
	return est
}

// Estimate is an upper bound on key hash h's count.
func (c *CMS) Estimate(h uint64) uint32 {
	m := ^uint32(0)
	for r := range c.rows {
		if v := c.rows[r][cmsIdx(h, r)]; v < m {
			m = v
		}
	}
	return m
}

// Reset zeroes the sketch.
func (c *CMS) Reset() { *c = CMS{} }

// Entry is a tracked key: its true count lies in [Count-Err, Count].
type Entry struct {
	Key   uint64
	Count uint32
	Err   uint32
}

// SpaceSaving keeps at most k keys in a min-heap by count (Metwally et al.).
// Every key whose true count exceeds N/k is guaranteed to be present, and
// each tracked count is an upper bound with a known error. When a CMS is
// supplied, a newcomer's count is min(evicted + n, CMS estimate): both are
// upper bounds, so the tighter one keeps the guarantee and shrinks the error.
type SpaceSaving struct {
	k     int
	h     ssHeap
	index map[uint64]int // key -> heap position
	total uint64
	floor uint32 // largest count ever evicted: bounds every key not tracked
}

func NewSpaceSaving(k int) *SpaceSaving {
	return &SpaceSaving{k: k, index: make(map[uint64]int, k)}
}

type ssHeap struct {
	e   []Entry
	idx map[uint64]int
}

func (h ssHeap) Len() int           { return len(h.e) }
func (h ssHeap) Less(i, j int) bool { return h.e[i].Count < h.e[j].Count }
func (h ssHeap) Swap(i, j int) {
	h.e[i], h.e[j] = h.e[j], h.e[i]
	h.idx[h.e[i].Key] = i
	h.idx[h.e[j].Key] = j
}
func (h *ssHeap) Push(x any) { e := x.(Entry); h.idx[e.Key] = len(h.e); h.e = append(h.e, e) }
func (h *ssHeap) Pop() any {
	e := h.e[len(h.e)-1]
	h.e = h.e[:len(h.e)-1]
	delete(h.idx, e.Key)
	return e
}

// Offer counts n occurrences of key; cmsEst is the CMS upper bound for the key
// after counting them (0 if no CMS). It reports whether key is newly tracked.
func (s *SpaceSaving) Offer(key uint64, n uint32, cmsEst uint32) bool {
	if s.h.idx == nil {
		s.h.idx = s.index
	}
	s.total += uint64(n)
	if i, ok := s.index[key]; ok {
		s.h.e[i].Count += n
		heap.Fix(&s.h, i)
		return false
	}
	if len(s.h.e) < s.k {
		heap.Push(&s.h, Entry{Key: key, Count: n})
		return true
	}
	min := s.h.e[0]
	// the newcomer may have been evicted before with up to max(min, floor)
	c := max(min.Count, s.floor) + n
	if cmsEst > 0 && cmsEst < c {
		c = cmsEst
	}
	if min.Count > s.floor {
		s.floor = min.Count
	}
	delete(s.index, min.Key)
	s.h.e[0] = Entry{Key: key, Count: c, Err: c - n}
	s.index[key] = 0
	heap.Fix(&s.h, 0)
	return true
}

// Summary freezes s into a compact, mergeable form.
func (s *SpaceSaving) Summary() Summary {
	out := Summary{Entries: append([]Entry(nil), s.h.e...), Total: s.total}
	out.Floor = s.floor // a key not listed was never seen or was evicted with at most this count
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Key < out.Entries[j].Key })
	return out
}

// Summary is a frozen Space-Saving result, sorted by key. Floor bounds the
// count of every key not listed (0: the list is exact and complete).
type Summary struct {
	Entries []Entry
	Floor   uint32
	Total   uint64
}

// Lookup returns bounds for key: upper and lower count.
func (s Summary) Lookup(key uint64) (upper, lower uint64) {
	i := sort.Search(len(s.Entries), func(i int) bool { return s.Entries[i].Key >= key })
	if i < len(s.Entries) && s.Entries[i].Key == key {
		e := s.Entries[i]
		return uint64(e.Count), uint64(e.Count - e.Err)
	}
	return uint64(s.Floor), 0
}

// Merge combines summaries of disjoint parts of the stream (mergeable
// summaries, Agarwal et al. 2012) and keeps the k largest by upper bound. A
// key missing from one side gets that side's floor as its possible count.
func Merge(k int, parts ...Summary) Summary {
	out := Summary{}
	keys := map[uint64]struct{}{}
	for _, p := range parts {
		out.Floor += p.Floor
		out.Total += p.Total
		for _, e := range p.Entries {
			keys[e.Key] = struct{}{}
		}
	}
	out.Entries = make([]Entry, 0, len(keys))
	for key := range keys {
		var up, low uint64
		for _, p := range parts {
			u, l := p.Lookup(key)
			up += u
			low += l
		}
		out.Entries = append(out.Entries, Entry{Key: key, Count: uint32(up), Err: uint32(up - low)})
	}
	if len(out.Entries) > k {
		sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Count > out.Entries[j].Count })
		if dropped := out.Entries[k].Count; dropped > out.Floor {
			out.Floor = dropped
		}
		out.Entries = out.Entries[:k]
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Key < out.Entries[j].Key })
	return out
}
