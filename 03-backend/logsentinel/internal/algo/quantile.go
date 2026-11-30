package algo

import (
	"errors"
	"hash/maphash"
)

// Module IV (LogSentinel v2 spec, section 5): out-of-order sliding window
// quantile and peak divergence.
//
// Events (t, v, id) arrive in any order. After each arrival the watermark is
// Wmax = max(t seen) - lag and the active window is [Wmax - w, Wmax], both
// ends inclusive. For the active events the window reports the maximum score,
// the lower median (the floor((m-1)/2)-th smallest, 0-based) and how many
// scores are strictly greater than 2 x median. All arithmetic is integer.
//
// Each event moves PENDING (t > Wmax, not counted yet) -> ACTIVE -> expired
// (t < Wmax - w, deleted for good, since Wmax never decreases). An arrival
// that is already older than the window is dropped without being stored.
//
// Indexes (the spec's "dual indexed" design):
//   - by score: a counted B-tree over the active events, answering max,
//     k-th smallest and "how many are <= x" in O(log K) worst case;
//   - by time: two binary min-heaps (pending, active). The watermark only
//     ever needs the oldest event of each, and a heap insert is O(1) on
//     average. Retractions use lazy deletion: the entry stays in the heap,
//     is recognised as stale when it surfaces, and a heap is rebuilt once
//     its stale entries outnumber its live ones, so memory stays O(K).
//
// Every event is inserted, moved and deleted at most once: N arrivals cost
// O(N log K) and memory is O(K), K = events still pending or active.
//
// Duplicate ids are detected only while the earlier event is still live:
// remembering every id ever seen would cost O(N) memory.

// MaxScore is the largest accepted score (the spec's v in [0, 10^9]).
const MaxScore = 1_000_000_000

// WindowStats is the answer after one arrival. An empty window reports
// Max = -1, Median = -1, Above = 0, Active = 0.
type WindowStats struct {
	Max    int64 // highest score in the window
	Median int64 // lower median score
	Above  int   // number of scores strictly greater than 2 x Median
	Active int   // number of events in the window
}

var (
	// ErrDuplicateID is returned by Add when the id is still live in the window.
	ErrDuplicateID = errors.New("algo: duplicate event id")
	// ErrOutOfRange is returned by Add for a score outside [0, MaxScore].
	ErrOutOfRange = errors.New("algo: score outside [0, 1e9]")
)

// QuantileWindow is the streaming engine. It is not safe for concurrent use.
type QuantileWindow struct {
	w, lag  int64
	maxT    int64
	started bool

	scores *BTree // active events, key = score<<32 | slot

	pendingH, activeH       []hEntry // min-heaps by time
	pendingDead, activeDead int      // stale entries in each heap

	// Live events sit in a slot pool. Index keys carry the slot number, not
	// the id string, so the indexes hold no pointers for the garbage
	// collector to scan; the slot also breaks ties between equal scores.
	slots []qEntry
	free  []int32

	// id -> slot: an open-addressing table of (hash, slot) with linear
	// probing. Each id is hashed once; growing the table reuses the stored
	// hashes, and the table itself holds no pointers.
	hashID func(string) uint64
	idTab  []idEntry
	idN    int
}

// idEntry is one id-table cell; ref is slot+1, and 0 marks an empty cell.
type idEntry struct {
	h   uint64
	ref int32
}

const (
	slotFree uint8 = iota
	slotPending
	slotActive
)

type qEntry struct {
	t, v  int64
	id    string
	idH   uint64 // hashID(id), kept to remove the id from the table on release
	gen   uint32 // bumped on release, so stale heap entries can be recognised
	state uint8
}

type hEntry struct {
	t    int64
	slot int32
	gen  uint32
}

// NewQuantileWindow creates an engine for window length w and watermark lag,
// in the same unit as the timestamps.
func NewQuantileWindow(w, lag int64) *QuantileWindow {
	seed := maphash.MakeSeed()
	return &QuantileWindow{
		w: w, lag: lag, scores: NewBTree(),
		hashID: func(s string) uint64 { return maphash.String(seed, s) },
	}
}

// Add ingests one event, advances the watermark and returns the window stats.
func (q *QuantileWindow) Add(t, v int64, id string) (WindowStats, error) {
	if v < 0 || v > MaxScore {
		return q.Stats(), ErrOutOfRange
	}
	h := q.hashID(id)
	if _, dup := q.lookupID(id, h); dup {
		return q.Stats(), ErrDuplicateID
	}
	if !q.started || t > q.maxT {
		q.maxT, q.started = t, true
	}
	hi := q.maxT - q.lag
	lo := hi - q.w
	if t >= lo { // older events can never enter the window: drop them
		s := q.alloc(t, v, id, h)
		if t > hi {
			q.slots[s].state = slotPending
			q.pendingH = heapPush(q.pendingH, hEntry{t, s, q.slots[s].gen})
		} else {
			q.activate(s)
		}
	}
	q.advance(lo, hi)
	return q.Stats(), nil
}

// Retract removes a live (pending or active) event by id and returns the new
// stats. It reports false, changing nothing, when the id is not live. The
// watermark is not moved back: it is defined by every timestamp seen,
// retracted ones included.
func (q *QuantileWindow) Retract(id string) (WindowStats, bool) {
	s, ok := q.lookupID(id, q.hashID(id))
	if !ok {
		return q.Stats(), false
	}
	if q.slots[s].state == slotActive {
		q.scores.Delete(scoreKey(q.slots[s].v, s))
		q.activeDead++
	} else {
		q.pendingDead++
	}
	q.release(s)
	q.pendingH, q.pendingDead = q.compact(q.pendingH, q.pendingDead, slotPending)
	q.activeH, q.activeDead = q.compact(q.activeH, q.activeDead, slotActive)
	return q.Stats(), true
}

// Stats returns the current window statistics.
func (q *QuantileWindow) Stats() WindowStats {
	m := q.scores.Len()
	if m == 0 {
		return WindowStats{Max: -1, Median: -1}
	}
	mx, _ := q.scores.Max()
	mk, _ := q.scores.Kth((m - 1) / 2)
	med := int64(mk >> 32)
	// scoreKey(2*med+1, 0) sorts after every score <= 2*med and not after
	// any larger one, so its rank is the number of scores not above.
	notAbove := q.scores.Rank(uint64(2*med+1) << 32)
	return WindowStats{Max: int64(mx >> 32), Median: med, Above: m - notAbove, Active: m}
}

// slidingWindowQuantile is Module IV in its "as submitted" form: the stats
// after each of the arrivals (ts[i], vs[i], ids[i]), in arrival order. An
// arrival that Add rejects leaves the stats unchanged for that position.
func slidingWindowQuantile(ts, vs []int64, ids []string, w, lag int64) []WindowStats {
	if len(ts) != len(vs) || len(ts) != len(ids) {
		panic("slidingWindowQuantile: ts, vs and ids must have the same length")
	}
	q := NewQuantileWindow(w, lag)
	out := make([]WindowStats, len(ts))
	for i := range ts {
		out[i], _ = q.Add(ts[i], vs[i], ids[i])
	}
	return out
}

// scoreKey packs a score (< 2^31 after validation) above the slot number.
func scoreKey(v int64, s int32) uint64 { return uint64(v)<<32 | uint64(uint32(s)) }

func (q *QuantileWindow) alloc(t, v int64, id string, h uint64) int32 {
	var s int32
	if n := len(q.free); n > 0 {
		s = q.free[n-1]
		q.free = q.free[:n-1]
	} else {
		s = int32(len(q.slots))
		q.slots = append(q.slots, qEntry{})
	}
	e := &q.slots[s]
	e.t, e.v, e.id, e.idH = t, v, id, h
	q.insertID(h, s)
	return s
}

func (q *QuantileWindow) release(s int32) {
	e := &q.slots[s]
	q.deleteID(e.idH, s)
	e.id, e.state = "", slotFree
	e.gen++
	q.free = append(q.free, s)
}

func (q *QuantileWindow) activate(s int32) {
	e := &q.slots[s]
	e.state = slotActive
	q.activeH = heapPush(q.activeH, hEntry{e.t, s, e.gen})
	q.scores.Insert(scoreKey(e.v, s))
}

// live reports whether heap entry h still refers to an event in that state.
func (q *QuantileWindow) isLive(h hEntry, state uint8) bool {
	e := &q.slots[h.slot]
	return e.gen == h.gen && e.state == state
}

// advance moves pending events the watermark has reached into the window and
// deletes active events that fell below its lower edge.
func (q *QuantileWindow) advance(lo, hi int64) {
	for len(q.pendingH) > 0 && q.pendingH[0].t <= hi {
		var h hEntry
		q.pendingH, h = heapPop(q.pendingH)
		switch {
		case !q.isLive(h, slotPending):
			q.pendingDead--
		case h.t < lo: // the watermark jumped past it entirely
			q.release(h.slot)
		default:
			q.activate(h.slot)
		}
	}
	for len(q.activeH) > 0 && q.activeH[0].t < lo {
		var h hEntry
		q.activeH, h = heapPop(q.activeH)
		if !q.isLive(h, slotActive) {
			q.activeDead--
			continue
		}
		q.scores.Delete(scoreKey(q.slots[h.slot].v, h.slot))
		q.release(h.slot)
	}
}

// compact rebuilds heap h without its stale entries once they outnumber the
// live ones; the O(len) rebuild is paid for by the retractions that made
// them, so it is O(1) amortised per retraction.
func (q *QuantileWindow) compact(h []hEntry, dead int, state uint8) ([]hEntry, int) {
	if dead <= len(h)-dead {
		return h, dead
	}
	keep := h[:0]
	for _, e := range h {
		if q.isLive(e, state) {
			keep = append(keep, e)
		}
	}
	clear(h[len(keep):])
	for i := len(keep)/2 - 1; i >= 0; i-- {
		heapDown(keep, i)
	}
	return keep, 0
}

// lookupID returns the slot of the live event with this id (h = hashID(id)).
func (q *QuantileWindow) lookupID(id string, h uint64) (int32, bool) {
	if len(q.idTab) == 0 {
		return 0, false
	}
	mask := len(q.idTab) - 1
	for i := int(h) & mask; ; i = (i + 1) & mask {
		e := q.idTab[i]
		if e.ref == 0 {
			return 0, false
		}
		if e.h == h && q.slots[e.ref-1].id == id {
			return e.ref - 1, true
		}
	}
}

// insertID records slot s under hash h, growing the table at 70% load.
func (q *QuantileWindow) insertID(h uint64, s int32) {
	if (q.idN+1)*10 > len(q.idTab)*7 {
		old := q.idTab
		q.idTab = make([]idEntry, max(16, 2*len(old)))
		for _, e := range old {
			if e.ref != 0 {
				q.placeID(e)
			}
		}
	}
	q.placeID(idEntry{h, s + 1})
	q.idN++
}

func (q *QuantileWindow) placeID(e idEntry) {
	mask := len(q.idTab) - 1
	i := int(e.h) & mask
	for q.idTab[i].ref != 0 {
		i = (i + 1) & mask
	}
	q.idTab[i] = e
}

// deleteID removes slot s (stored under hash h) and closes the gap by
// shifting later entries of the probe run back, so no tombstones are needed.
func (q *QuantileWindow) deleteID(h uint64, s int32) {
	mask := len(q.idTab) - 1
	i := int(h) & mask
	for q.idTab[i].ref != s+1 {
		i = (i + 1) & mask
	}
	for j := (i + 1) & mask; q.idTab[j].ref != 0; j = (j + 1) & mask {
		k := int(q.idTab[j].h) & mask // the cell this entry would like to be in
		// It can move back to the gap at i unless its home k lies
		// cyclically in (i, j].
		if (i < j && (k <= i || k > j)) || (i > j && k <= i && k > j) {
			q.idTab[i] = q.idTab[j]
			i = j
		}
	}
	q.idTab[i] = idEntry{}
	q.idN--
}

func heapPush(h []hEntry, e hEntry) []hEntry {
	h = append(h, e)
	i := len(h) - 1
	for i > 0 {
		p := (i - 1) / 2
		if h[p].t <= h[i].t {
			break
		}
		h[p], h[i] = h[i], h[p]
		i = p
	}
	return h
}

func heapPop(h []hEntry) ([]hEntry, hEntry) {
	top := h[0]
	n := len(h) - 1
	h[0] = h[n]
	h = h[:n]
	heapDown(h, 0)
	return h, top
}

func heapDown(h []hEntry, i int) {
	for {
		l := 2*i + 1
		if l >= len(h) {
			return
		}
		m := l
		if r := l + 1; r < len(h) && h[r].t < h[l].t {
			m = r
		}
		if h[i].t <= h[m].t {
			return
		}
		h[i], h[m] = h[m], h[i]
		i = m
	}
}
