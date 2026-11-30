package stream

import (
	"sort"
	"strings"
	"time"
)

// Engine design (v2 Module III):
//
//   - Event time is cut into 1-second buckets held in a ring of RingSeconds
//     (17 min: more than the 15-minute out-of-order arrivals the spec
//     describes). Each bucket tracks failed logins with a Space-Saving heap
//     (k = 512) whose newcomers are bounded by a Count-Min Sketch (4 x 2^16).
//   - A segment tree over the ring merges bucket summaries; any window is
//     O(log n) node merges. Nodes are rebuilt lazily, only when dirty.
//   - Watermark: a t-Digest of lateness (ingest - occurred). W = now -
//     min(P99.5 lateness, L), L = 300 s. When W passes the end of a second,
//     the window [end-Window, end) is evaluated and its alerts emitted.
//   - An event behind W but within L corrects already emitted windows: the
//     engine emits a retraction of the old result and the corrected one (or a
//     late alert). An event older than W-L is still counted (the ring holds
//     it), and is itself reported: shipping logs 6 minutes late cannot hide
//     an attack from a 5-minute window.
//   - Kill chains: the SFA (killchain.go), on event time, keyed by actor.
//
// Memory is bounded by the ring, k and the register cap, never by the number
// of distinct source IPs.

const (
	RingSeconds = 1024
	K           = 512
)

// Config tunes the engine.
type Config struct {
	Window        time.Duration // sliding window for spike rules (5 min)
	Lateness      time.Duration // allowed lateness horizon L (300 s)
	Quantile      float64       // lateness quantile for the watermark (0.995)
	IPThreshold   uint64        // failed logins per source IP per window
	UserThreshold uint64        // failed logins per user per window
	Signatures    []Signature
	MaxRegisters  int
}

// DefaultConfig: the spec's numbers and the default kill chain.
func DefaultConfig() Config {
	sig, _ := Compile("privilege-escalation: auth.login[outcome=failure]>=10 -> auth.login[outcome=success] -> iam.role.grant -> data.export within 1h")
	return Config{Window: 5 * time.Minute, Lateness: 300 * time.Second, Quantile: 0.995,
		IPThreshold: 50, UserThreshold: 50, Signatures: []Signature{sig}, MaxRegisters: 20_000}
}

// Event is what the engine needs from a log event.
type Event struct {
	Stream   string
	Actor    string
	Action   string
	Attrs    map[string]string // payload fields (outcome, source_ip, ...)
	Occurred time.Time
	Ingested time.Time
}

// Output is one engine result.
type Output struct {
	Kind      string      `json:"kind"` // heavy_hitter | retract | update | late_beyond_horizon | kill_chain
	Key       string      `json:"key,omitempty"`
	Count     uint64      `json:"count,omitempty"` // guaranteed lower bound
	Upper     uint64      `json:"upper,omitempty"` // upper bound
	Window    string      `json:"window,omitempty"`
	Late      bool        `json:"late,omitempty"`
	Detail    string      `json:"detail,omitempty"`
	Chain     *ChainMatch `json:"chain,omitempty"`
	Watermark time.Time   `json:"watermark"`
}

type bucket struct {
	sec    int64
	ss     *SpaceSaving // open bucket (nil once frozen)
	sum    Summary      // cached / frozen summary
	stale  bool         // sum must be rebuilt from ss
	failed uint64
}

type node struct {
	sum   Summary
	dirty bool
}

// Engine is not safe for concurrent use (one goroutine per engine).
type Engine struct {
	cfg     Config
	ring    [RingSeconds]bucket
	tree    [2 * RingSeconds]node
	cms     [2]*CMS // alternating epochs of RingSeconds/2 event-time seconds
	cmsEp   [2]int64
	digest  *TDigest
	lag     time.Duration // cached P99.5 lateness
	lagAge  int
	sfa     *SFA
	names   map[uint64]string
	newest  int64 // newest event-time second in the ring
	now     time.Time
	wm      int64                       // last second boundary evaluated
	emitted map[int64]map[uint64]uint64 // window end -> key -> reported lower bound
	late    map[uint64]int64            // keys touched behind the watermark -> oldest second
	failed  uint64

	Stats struct {
		Events, Late, BeyondHorizon, BeyondRing, Retractions, Alerts, Chains uint64
	}
}

func NewEngine(cfg Config) *Engine {
	e := &Engine{cfg: cfg, digest: NewTDigest(100), sfa: NewSFA(cfg.Signatures, cfg.MaxRegisters),
		names: map[uint64]string{}, newest: -1, emitted: map[int64]map[uint64]uint64{}, late: map[uint64]int64{}}
	e.cms[0], e.cms[1] = &CMS{}, &CMS{}
	e.cmsEp = [2]int64{-1, -1}
	for i := range e.ring {
		e.ring[i].sec = -1
	}
	return e
}

func (e *Engine) name(h uint64, s string) {
	if len(e.names) >= 1<<15 {
		clear(e.names) // bounded; hot keys come straight back
	}
	e.names[h] = s
}

// Watermark is the current event-time watermark.
func (e *Engine) Watermark() time.Time {
	if e.lagAge == 0 || e.lagAge >= 1024 {
		e.lag = time.Duration(e.digest.Quantile(e.cfg.Quantile) * float64(time.Second))
		e.lagAge = 0
	}
	lag := e.lag
	if lag < 0 {
		lag = 0
	}
	if lag > e.cfg.Lateness {
		lag = e.cfg.Lateness
	}
	return e.now.Add(-lag)
}

// Process feeds one event and returns what it caused.
func (e *Engine) Process(ev Event) []Output {
	e.Stats.Events++
	if ev.Ingested.After(e.now) {
		e.now = ev.Ingested
	}
	e.digest.Add(ev.Ingested.Sub(ev.Occurred).Seconds())
	e.lagAge++
	wm := e.Watermark()
	sec := ev.Occurred.Unix()
	var out []Output

	if sec < wm.Unix() {
		e.Stats.Late++
	}
	if ev.Occurred.Before(wm.Add(-e.cfg.Lateness)) {
		e.Stats.BeyondHorizon++
		if e.Stats.BeyondHorizon%1000 == 1 { // report, rate-limited
			out = append(out, Output{Kind: "late_beyond_horizon", Key: ev.Stream, Late: true, Watermark: wm,
				Detail: "event " + wm.Sub(ev.Occurred).Round(time.Second).String() + " behind the watermark (allowed lateness " + e.cfg.Lateness.String() + "): delayed log shipping; counted anyway"})
		}
	}

	if ev.Action == "auth.login" && ev.Attrs["outcome"] == "failure" {
		out = append(out, e.countFailure(ev, sec, wm)...)
	}
	for _, m := range e.sfa.Process(ev.Actor, ev.Action, ev.Attrs, ev.Occurred.UnixMilli()) {
		m := m
		e.Stats.Chains++
		out = append(out, Output{Kind: "kill_chain", Key: ev.Actor, Chain: &m, Watermark: wm, Late: m.Shuffled})
	}
	return append(out, e.advance(wm)...)
}

func (e *Engine) countFailure(ev Event, sec int64, wm time.Time) []Output {
	if e.newest >= 0 && sec <= e.newest-RingSeconds {
		e.Stats.BeyondRing++
		return nil // older than the ring: only the beyond-horizon report remains
	}
	e.sweep(sec)
	keys, nk := failureKeys(ev)
	var hs [2]uint64
	for i := 0; i < nk; i++ {
		hs[i] = hashKey(keys[i].prefix, keys[i].val)
	}
	b := &e.ring[sec%RingSeconds]
	if b.ss == nil && b.sec == sec && len(b.sum.Entries) > 0 {
		// frozen bucket (behind W-L): classic Space-Saving on the summary
		for i := 0; i < nk; i++ {
			e.lateFrozen(b, hs[i], keys[i])
		}
	} else {
		if b.ss == nil {
			b.ss = NewSpaceSaving(K)
		}
		ep := sec / (RingSeconds / 2)
		c := e.cms[ep%2]
		if e.cmsEp[ep%2] != ep {
			c.Reset()
			e.cmsEp[ep%2] = ep
		}
		for i := 0; i < nk; i++ {
			est := c.Add(hs[i]^uint64(sec)*0x9e3779b97f4a7c15, 1)
			if b.ss.Offer(hs[i], 1, est) { // newly tracked in this second: remember its name
				e.name(hs[i], keys[i].prefix+keys[i].val)
			}
		}
		b.stale = true
	}
	b.failed++
	e.failed++
	e.markDirty(sec)
	if sec < wm.Unix() && len(e.late) < 4096 {
		for i := 0; i < nk; i++ {
			if old, ok := e.late[hs[i]]; !ok || sec < old {
				e.late[hs[i]] = sec
			}
		}
	}
	return nil
}

type fkey struct{ prefix, val string }

func failureKeys(ev Event) ([2]fkey, int) {
	keys := [2]fkey{{"user:", ev.Actor}}
	if ip := ev.Attrs["source_ip"]; ip != "" {
		keys[1] = fkey{"ip:", ip}
		return keys, 2
	}
	return keys, 1
}

// lateFrozen applies classic Space-Saving to a frozen summary.
func (e *Engine) lateFrozen(b *bucket, h uint64, k fkey) {
	{
		s := &b.sum
		s.Total++
		i := sort.Search(len(s.Entries), func(i int) bool { return s.Entries[i].Key >= h })
		if i < len(s.Entries) && s.Entries[i].Key == h {
			s.Entries[i].Count++
			return
		}
		e.name(h, k.prefix+k.val)
		if len(s.Entries) < K {
			s.Entries = append(s.Entries, Entry{})
			copy(s.Entries[i+1:], s.Entries[i:])
			s.Entries[i] = Entry{Key: h, Count: 1}
			return
		}
		m := 0
		for j := range s.Entries {
			if s.Entries[j].Count < s.Entries[m].Count {
				m = j
			}
		}
		min := s.Entries[m].Count
		if min > s.Floor {
			s.Floor = min // the evicted key keeps this bound
		}
		base := s.Floor
		s.Entries[m] = Entry{Key: h, Count: base + 1, Err: base}
		sort.Slice(s.Entries, func(a, c int) bool { return s.Entries[a].Key < s.Entries[c].Key })
	}
}

// sweep claims ring slots for seconds newer than any seen, clearing what the
// slot held 1024 s earlier.
func (e *Engine) sweep(sec int64) {
	if sec <= e.newest {
		return
	}
	from := e.newest + 1
	if e.newest < 0 || sec-from >= RingSeconds {
		from = sec - RingSeconds + 1
	}
	for s := from; s <= sec; s++ {
		b := &e.ring[s%RingSeconds]
		if b.sec != s {
			*b = bucket{sec: s}
			e.markDirty(s)
		}
	}
	e.newest = sec
}

func (e *Engine) markDirty(sec int64) {
	for i := (int(sec%RingSeconds) + RingSeconds) / 2; i >= 1; i /= 2 {
		e.tree[i].dirty = true
	}
}

func (e *Engine) leafSummary(i int) Summary {
	b := &e.ring[i]
	if b.ss != nil && b.stale {
		b.sum = b.ss.Summary()
		b.stale = false
	}
	return b.sum
}

func (e *Engine) nodeSummary(i int) Summary {
	if i >= RingSeconds {
		return e.leafSummary(i - RingSeconds)
	}
	n := &e.tree[i]
	if n.dirty {
		n.sum = Merge(K, e.nodeSummary(2*i), e.nodeSummary(2*i+1))
		n.dirty = false
	}
	return n.sum
}

// windowNodes returns the tree nodes covering event-time seconds [from, to).
func (e *Engine) windowNodes(from, to int64) []Summary {
	if to-from > RingSeconds {
		from = to - RingSeconds
	}
	var parts []Summary
	add := func(l, r int) { // slots [l, r)
		for l, r = l+RingSeconds, r+RingSeconds; l < r; l, r = l/2, r/2 {
			if l&1 == 1 {
				parts = append(parts, e.nodeSummary(l))
				l++
			}
			if r&1 == 1 {
				r--
				parts = append(parts, e.nodeSummary(r))
			}
		}
	}
	l, r := int(from%RingSeconds), int(to%RingSeconds)
	switch {
	case from >= to:
	case l < r:
		add(l, r)
	default: // wraps around the ring
		add(l, RingSeconds)
		add(0, r)
	}
	return parts
}

// windowSummary merges the buckets of event-time seconds [from, to).
func (e *Engine) windowSummary(from, to int64) Summary { return Merge(K, e.windowNodes(from, to)...) }

// windowLookup bounds one key's count in [from, to) without merging summaries.
func (e *Engine) windowLookup(from, to int64, h uint64) (up, low uint64) {
	for _, p := range e.windowNodes(from, to) {
		u, l := p.Lookup(h)
		up, low = up+u, low+l
	}
	return up, low
}

func (e *Engine) threshold(key string) uint64 {
	if strings.HasPrefix(key, "ip:") {
		return e.cfg.IPThreshold
	}
	return e.cfg.UserThreshold
}

// advance evaluates every window whose end the watermark has passed, then
// corrects already emitted windows touched by late events.
func (e *Engine) advance(wm time.Time) []Output {
	end := wm.Unix()
	if e.wm == 0 {
		e.wm = end
		return nil
	}
	var out []Output
	if end > e.wm {
		if end-e.wm > 60 { // a big jump: evaluate the latest window only
			e.wm = end - 1
		}
		for t := e.wm + 1; t <= end; t++ {
			out = append(out, e.evaluate(t, wm)...)
		}
		e.wm = end
		e.freeze(wm)
		for k := range e.emitted {
			if k < end-int64(e.cfg.Lateness/time.Second)-1 {
				delete(e.emitted, k)
			}
		}
	}
	if len(e.late) > 0 {
		out = append(out, e.correct(wm)...)
	}
	return out
}

func (e *Engine) windowLabel(end int64) string {
	w := int64(e.cfg.Window / time.Second)
	return time.Unix(end-w, 0).UTC().Format("15:04:05") + "-" + time.Unix(end, 0).UTC().Format("15:04:05")
}

func (e *Engine) evaluate(end int64, wm time.Time) []Output {
	w := int64(e.cfg.Window / time.Second)
	s := e.windowSummary(end-w, end)
	rep := map[uint64]uint64{}
	var out []Output
	for _, en := range s.Entries {
		low := uint64(en.Count - en.Err)
		key := e.names[en.Key]
		if key == "" || low < e.threshold(key) {
			continue
		}
		rep[en.Key] = low
		prev := e.emitted[end-1]
		if _, already := prev[en.Key]; !already { // a new incident, not every second of it
			e.Stats.Alerts++
			out = append(out, Output{Kind: "heavy_hitter", Key: key, Count: low, Upper: uint64(en.Count), Window: e.windowLabel(end), Watermark: wm})
		}
	}
	e.emitted[end] = rep
	delete(e.emitted, end-int64(e.cfg.Lateness/time.Second)-1)
	return out
}

// correct re-checks, for each key touched behind the watermark, the windows
// already emitted that contain the late second.
func (e *Engine) correct(wm time.Time) []Output {
	w := int64(e.cfg.Window / time.Second)
	var out []Output
	for h, sec := range e.late {
		key := e.names[h]
		for end := sec + 1; end <= e.wm && end <= sec+w; end++ {
			rep, ok := e.emitted[end]
			if !ok {
				continue
			}
			up, low := e.windowLookup(end-w, end, h)
			old, had := rep[h]
			switch {
			case had && low != old:
				e.Stats.Retractions++
				out = append(out,
					Output{Kind: "retract", Key: key, Count: old, Window: e.windowLabel(end), Late: true, Watermark: wm},
					Output{Kind: "update", Key: key, Count: low, Upper: up, Window: e.windowLabel(end), Late: true, Watermark: wm})
				rep[h] = low
			case !had && key != "" && low >= e.threshold(key):
				e.Stats.Alerts++
				out = append(out, Output{Kind: "heavy_hitter", Key: key, Count: low, Upper: up, Window: e.windowLabel(end), Late: true, Watermark: wm,
					Detail: "late events pushed an already emitted window over the threshold"})
				rep[h] = low
			}
		}
	}
	clear(e.late)
	return out
}

// freeze drops the mutable heaps of buckets behind W-L (they keep their summary).
func (e *Engine) freeze(wm time.Time) {
	cut := wm.Add(-e.cfg.Lateness).Unix()
	for s := cut - 60; s < cut; s++ {
		if s < 0 {
			continue
		}
		b := &e.ring[s%RingSeconds]
		if b.sec == s && b.ss != nil {
			e.leafSummary(int(s % RingSeconds))
			b.ss = nil
		}
	}
}

// Top returns the window's heaviest keys (for dashboards).
func (e *Engine) Top(n int) []Output {
	wm := e.Watermark()
	end := wm.Unix()
	s := e.windowSummary(end-int64(e.cfg.Window/time.Second), end)
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Count > s.Entries[j].Count })
	var out []Output
	for _, en := range s.Entries[:min(n, len(s.Entries))] {
		out = append(out, Output{Kind: "top", Key: e.names[en.Key], Count: uint64(en.Count - en.Err), Upper: uint64(en.Count), Window: e.windowLabel(end), Watermark: wm})
	}
	return out
}

// LatenessP995 is the current P99.5 lateness.
func (e *Engine) LatenessP995() time.Duration {
	return time.Duration(e.digest.Quantile(e.cfg.Quantile) * float64(time.Second))
}

// Registers is the number of kill-chain registers in use.
func (e *Engine) Registers() int { return e.sfa.Registers() }
