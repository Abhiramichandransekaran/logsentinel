package stream

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// A kill-chain signature is compiled into a symbolic finite automaton (SFA):
// states 0..n, and the transition out of state i is labelled not by a
// letter but by a predicate over events (action and payload fields), taken
// Min times. Every other event is a self-loop (benign noise is ignored). Each
// actor has its own registers: per state, the event times that satisfied its
// predicate. Matching is done on EVENT time, not arrival order, so a chain
// whose steps arrive out of order (agent buffering, partitions) is still
// recognised once all its steps are in, and the result is the same for any
// arrival order (deterministic).
//
//	auth.login[outcome=failure]>=10 -> auth.login[outcome=success] -> iam.role.grant -> data.export within 1h
type Signature struct {
	Name   string
	Steps  []Step
	Within time.Duration // first step to last step
	Text   string
}

// Step is one transition.
type Step struct {
	Action string
	Field  string // optional payload field
	Value  string
	Min    int
}

func (s Step) match(action string, attrs map[string]string) bool {
	return action == s.Action && (s.Field == "" || attrs[s.Field] == s.Value)
}

var stepRE = regexp.MustCompile(`^([a-z][a-z0-9_.:-]*)(?:\[([a-z_]+)=([A-Za-z0-9_.:-]+)\])?(?:\s*>=\s*(\d+))?$`)

// Compile parses "name: step -> step ... within <duration>".
func Compile(spec string) (Signature, error) {
	sig := Signature{Text: spec, Within: 24 * time.Hour}
	name, body, ok := strings.Cut(spec, ":")
	if !ok {
		return sig, fmt.Errorf("signature needs a name: %q", spec)
	}
	sig.Name = strings.TrimSpace(name)
	body = strings.TrimSpace(body)
	if i := strings.LastIndex(body, " within "); i >= 0 {
		d, err := time.ParseDuration(strings.TrimSpace(body[i+8:]))
		if err != nil {
			return sig, fmt.Errorf("within: %w", err)
		}
		sig.Within, body = d, body[:i]
	}
	for _, part := range strings.Split(body, "->") {
		m := stepRE.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return sig, fmt.Errorf("bad step %q", strings.TrimSpace(part))
		}
		st := Step{Action: m[1], Field: m[2], Value: m[3], Min: 1}
		if m[4] != "" {
			st.Min, _ = strconv.Atoi(m[4])
		}
		sig.Steps = append(sig.Steps, st)
	}
	if len(sig.Steps) < 2 {
		return sig, fmt.Errorf("a kill chain needs at least two steps")
	}
	return sig, nil
}

const perStepCap = 64 // timestamps kept per register (bounded memory)

type regKey struct {
	sig   int
	actor string
}

type register struct {
	times   [][]int64 // per step, sorted event times (ms)
	prior   int       // first-step events seen before the register existed (times unknown: taken as earliest)
	newest  int64
	alerted [][2]int64 // [start, end] of chains already reported
}

// reported says whether [start, end] overlaps a chain already reported: the
// extra failures of one attack must not report it again from a later start.
func (r *register) reported(start, end int64) bool {
	for _, a := range r.alerted {
		if start <= a[1] && a[0] <= end {
			return true
		}
	}
	return false
}

// SFA runs compiled signatures over events, keyed by actor.
type SFA struct {
	sigs      []Signature
	regs      map[regKey]*register
	maxRegs   int
	Evictions uint64

	// Admission: first-step events (e.g. failed logins) of actors without a
	// register are only counted, in a Count-Min Sketch (two epochs of half the
	// signature window); an actor gets a register at its Admit-th one. A botnet's
	// millions of one-off actors never take a register, so they cannot evict a
	// real chain. Later steps always get a register (they are rare).
	Admit   int
	admit   [2]*CMS
	admitEp [2]int64
}

func NewSFA(sigs []Signature, maxRegs int) *SFA {
	f := &SFA{sigs: sigs, regs: map[regKey]*register{}, maxRegs: maxRegs, Admit: 5}
	f.admit[0], f.admit[1] = &CMS{}, &CMS{}
	f.admitEp = [2]int64{-1, -1}
	return f
}

// ChainMatch is a recognised kill chain.
type ChainMatch struct {
	Signature string    `json:"signature"`
	Actor     string    `json:"actor"`
	Steps     []string  `json:"steps"`        // step text
	At        []int64   `json:"at_ms"`        // event time of the step that completed each state
	Start     time.Time `json:"start"`        // first event of the chain
	End       time.Time `json:"end"`          // last event of the chain
	Span      string    `json:"span"`         // End - Start
	Shuffled  bool      `json:"out_of_order"` // completed by an event older than one already seen
}

// Process feeds one event; it returns chains completed by it.
func (f *SFA) Process(actor, action string, attrs map[string]string, t int64) []ChainMatch {
	var out []ChainMatch
	for si, sig := range f.sigs {
		hit := -1
		for i, st := range sig.Steps {
			if st.match(action, attrs) {
				hit = i
				break
			}
		}
		if hit < 0 {
			continue
		}
		key := regKey{si, actor}
		r := f.regs[key]
		var firstSeen uint32
		if sig.Steps[0].match(action, attrs) {
			firstSeen = f.countFirst(si, actor, t, sig.Within)
		}
		if r == nil {
			if hit == 0 && !laterStep(sig, action, attrs) && firstSeen < uint32(f.Admit) {
				continue // counted, not admitted yet
			}
			if len(f.regs) >= f.maxRegs {
				f.evict(t, sig.Within)
			}
			r = &register{times: make([][]int64, len(sig.Steps))}
			if firstSeen > 0 {
				r.prior = int(firstSeen) - 1 // this event is recorded with its time below
			} else {
				r.prior = int(f.estimateFirst(si, actor, t, sig.Within))
			}
			f.regs[key] = r
		}
		shuffled := t < r.newest
		if t > r.newest {
			r.newest = t
		}
		// the event may satisfy several steps with the same predicate
		for i, st := range sig.Steps {
			if st.match(action, attrs) {
				r.times[i] = insertCapped(r.times[i], t, r.newest-sig.Within.Milliseconds())
			}
		}
		if m, ok := f.match(sig, r); ok {
			m.Actor, m.Shuffled = actor, shuffled
			out = append(out, m)
		}
	}
	return out
}

// insertCapped keeps ts sorted, drops times older than floor, caps the length.
func insertCapped(ts []int64, t, floor int64) []int64 {
	i := sort.Search(len(ts), func(i int) bool { return ts[i] >= t })
	ts = append(ts, 0)
	copy(ts[i+1:], ts[i:])
	ts[i] = t
	j := 0
	for j < len(ts) && ts[j] < floor {
		j++
	}
	ts = ts[j:]
	if len(ts) > perStepCap {
		ts = ts[len(ts)-perStepCap:]
	}
	return ts
}

// match finds the earliest-starting complete chain within the time limit
// that was not reported yet: for each candidate start, take for every step
// the earliest Min events after the previous step (greedy earliest is optimal
// for ordered matching).
func (f *SFA) match(sig Signature, r *register) (ChainMatch, bool) {
	first := r.times[0]
	for s := 0; s < len(first); s++ {
		need := sig.Steps[0].Min
		if s == 0 {
			need = max(1, need-r.prior) // prior first-step events count, before the earliest known one
		}
		if s+need > len(first) {
			break
		}
		start := first[s]
		at := make([]int64, len(sig.Steps))
		at[0] = first[s+need-1]
		ok := true
		for i := 1; i < len(sig.Steps); i++ {
			ts := r.times[i]
			j := sort.Search(len(ts), func(k int) bool { return ts[k] > at[i-1] })
			if j+sig.Steps[i].Min > len(ts) {
				ok = false
				break
			}
			at[i] = ts[j+sig.Steps[i].Min-1]
		}
		if !ok {
			break // later starts only move every step later
		}
		end := at[len(at)-1]
		if end-start > sig.Within.Milliseconds() || r.reported(start, end) {
			continue
		}
		// Older reports can no longer overlap a chain inside the window.
		floor := r.newest - 2*sig.Within.Milliseconds()
		kept := r.alerted[:0]
		for _, a := range r.alerted {
			if a[1] >= floor {
				kept = append(kept, a)
			}
		}
		r.alerted = append(kept, [2]int64{start, end})
		m := ChainMatch{Signature: sig.Name, At: at, Start: time.UnixMilli(start).UTC(), End: time.UnixMilli(end).UTC()}
		for _, st := range sig.Steps {
			m.Steps = append(m.Steps, stepText(st))
		}
		m.Span = (time.Duration(end-start) * time.Millisecond).Round(time.Second).String()
		return m, true
	}
	return ChainMatch{}, false
}

func stepText(s Step) string {
	t := s.Action
	if s.Field != "" {
		t += "[" + s.Field + "=" + s.Value + "]"
	}
	if s.Min > 1 {
		t += ">=" + strconv.Itoa(s.Min)
	}
	return t
}

// evict frees registers when the cap is reached: first those with no event
// inside the signature window and actors with only a few first-step events
// (a botnet's one-failure actors), then others that never got past the first step
// and only then anything. A chain that has
// progressed is the last thing dropped.
func (f *SFA) evict(now int64, within time.Duration) {
	// Go map iteration starts at a random point: a bounded sample.
	var victims, stuck, fallback []regKey
	seen := 0
	for k, r := range f.regs {
		switch {
		case r.newest < now-within.Milliseconds() || !r.progressed() && r.prior+len(r.times[0]) < 5:
			victims = append(victims, k) // expired, or noise: a few first-step events only
		case !r.progressed() && len(stuck) < 256:
			stuck = append(stuck, k)
		case len(fallback) < 64:
			fallback = append(fallback, k)
		}
		if seen++; seen >= 1024 || len(victims) >= 256 {
			break
		}
	}
	if len(victims) == 0 {
		victims = stuck
	}
	if len(victims) == 0 {
		victims = fallback
	}
	for _, k := range victims {
		delete(f.regs, k)
		f.Evictions++
	}
}

func (r *register) progressed() bool {
	for _, ts := range r.times[1:] {
		if len(ts) > 0 {
			return true
		}
	}
	return false
}

// Registers is the number of live per-actor registers.
func (f *SFA) Registers() int { return len(f.regs) }

func laterStep(sig Signature, action string, attrs map[string]string) bool {
	for _, st := range sig.Steps[1:] {
		if st.match(action, attrs) {
			return true
		}
	}
	return false
}

func (f *SFA) admitSketch(t int64, within time.Duration) (cur, prev *CMS) {
	half := max(within.Milliseconds()/2, 1)
	ep := t / half
	i := int(ep % 2)
	if f.admitEp[i] != ep {
		if f.admitEp[i] < ep {
			f.admit[i].Reset()
			f.admitEp[i] = ep
		} else {
			return nil, nil // an epoch already gone: too old to count
		}
	}
	if f.admitEp[1-i] == ep-1 {
		prev = f.admit[1-i]
	}
	return f.admit[i], prev
}

// countFirst counts a first-step event and returns the actor's estimate.
func (f *SFA) countFirst(si int, actor string, t int64, within time.Duration) uint32 {
	h := hashKey("", actor) ^ uint64(si)*0x9e3779b97f4a7c15
	cur, prev := f.admitSketch(t, within)
	if cur == nil {
		return 0
	}
	n := cur.Add(h, 1)
	if prev != nil {
		n += prev.Estimate(h)
	}
	return n
}

func (f *SFA) estimateFirst(si int, actor string, t int64, within time.Duration) uint32 {
	h := hashKey("", actor) ^ uint64(si)*0x9e3779b97f4a7c15
	cur, prev := f.admitSketch(t, within)
	if cur == nil {
		return 0
	}
	n := cur.Estimate(h)
	if prev != nil {
		n += prev.Estimate(h)
	}
	return n
}
