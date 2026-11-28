// Package forensics turns raw events into findings. Every rule is a direct
// application of a LeetCode technique from package algo:
//
//	brute_force / password_spray  sliding window over sorted timestamps (two pointers)
//	ip_hopping                    sliding window + frequency map (distinct count)
//	spike series                  rolling sum + monotonic-deque rolling max (LC 239)
//	priv_esc_then_data_access     two-pointer sequence matching on a sorted timeline
//	deploy/maintenance windows    stack pairing of start/end events
//	root-cause correlation        interval merge (LC 56) + interval intersection (LC 986)
//	global timeline               k-way heap merge of per-stream lists (LC 23)
package forensics

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"logsentinel/internal/algo"
	"logsentinel/internal/store"
)

// Params control detection sensitivity.
type Params struct {
	Window           time.Duration `json:"window"`
	Bucket           time.Duration `json:"bucket"`
	FailThreshold    int           `json:"fail_threshold"`
	SprayActors      int           `json:"spray_distinct_actors"`
	IPWindow         time.Duration `json:"ip_window"`
	IPDistinct       int           `json:"ip_distinct"`
	EscalationWindow time.Duration `json:"escalation_window"`
}

// Defaults are tuned for the demo traffic generator.
func Defaults() Params {
	return Params{Window: 5 * time.Minute, Bucket: time.Minute, FailThreshold: 8, SprayActors: 4,
		IPWindow: 10 * time.Minute, IPDistinct: 3, EscalationWindow: 30 * time.Minute}
}

// Ref points at an evidence record in the ledger.
type Ref struct {
	StreamID   string    `json:"stream_id"`
	Seq        int64     `json:"seq_no"`
	EventID    string    `json:"event_id"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"`
	SourceIP   string    `json:"source_ip,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
}

// Incident is one finding.
type Incident struct {
	ID        string    `json:"id"`
	Rule      string    `json:"rule"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`
	Actor     string    `json:"actor,omitempty"`
	SourceIPs []string  `json:"source_ips,omitempty"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Count     int       `json:"count"`
	Peak      int       `json:"peak"`
	Technique string    `json:"technique"`
	Evidence  []Ref     `json:"evidence"`
}

// Point is one bucket of the spike series.
type Point struct {
	T          time.Time `json:"t"`
	Total      int       `json:"total"`
	Failed     int       `json:"failed"`
	WindowSum  int       `json:"window_sum"`  // failed logins in the trailing window
	WindowPeak int       `json:"window_peak"` // max single-bucket failures in the trailing window
	Spike      bool      `json:"spike"`
}

// Window is a labelled time range (incident period, deploy, maintenance, token).
type Window struct {
	Kind  string    `json:"kind"`
	Label string    `json:"label"`
	Actor string    `json:"actor,omitempty"` // token owner
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Open  bool      `json:"open,omitempty"` // no end event seen
}

// Correlation links an incident to an overlapping context window.
type Correlation struct {
	IncidentID  string    `json:"incident_id"`
	Incident    string    `json:"incident"`
	Context     Window    `json:"context"`
	OverlapFrom time.Time `json:"overlap_from"`
	OverlapTo   time.Time `json:"overlap_to"`
	Hint        string    `json:"hint"`
}

// Report is the anomalies response.
type Report struct {
	From            time.Time     `json:"from"`
	To              time.Time     `json:"to"`
	Params          ParamsView    `json:"params"`
	EventsAnalyzed  int           `json:"events_analyzed"`
	Streams         []string      `json:"streams"`
	Series          []Point       `json:"series"`
	Spikes          []Window      `json:"spikes"`
	Incidents       []Incident    `json:"incidents"`
	IncidentWindows []Window      `json:"incident_windows"`
	ContextWindows  []Window      `json:"context_windows"`
	Correlations    []Correlation `json:"correlations"`
	DurationMs      float64       `json:"duration_ms"`
}

// ParamsView is Params with human-readable durations.
type ParamsView struct {
	Window           string `json:"window"`
	Bucket           string `json:"bucket"`
	FailThreshold    int    `json:"fail_threshold"`
	SprayActors      int    `json:"spray_distinct_actors"`
	IPWindow         string `json:"ip_window"`
	IPDistinct       int    `json:"ip_distinct"`
	EscalationWindow string `json:"escalation_window"`
}

func (p Params) View() ParamsView {
	return ParamsView{p.Window.String(), p.Bucket.String(), p.FailThreshold, p.SprayActors, p.IPWindow.String(), p.IPDistinct, p.EscalationWindow.String()}
}

type ev struct {
	*store.EventRow
	ip      string
	outcome string
	p       map[string]any
}

func wrap(rows []store.EventRow) []ev {
	out := make([]ev, len(rows))
	for i := range rows {
		e := ev{EventRow: &rows[i]}
		_ = json.Unmarshal(rows[i].Payload, &e.p)
		e.ip, _ = e.p["source_ip"].(string)
		e.outcome, _ = e.p["outcome"].(string)
		out[i] = e
	}
	return out
}

func (e ev) ref() Ref {
	return Ref{StreamID: e.StreamID, Seq: e.Seq, EventID: e.EventID, Action: e.Action, Actor: e.Actor, SourceIP: e.ip, OccurredAt: e.OccurredAt}
}

func (e ev) public() bool {
	ls, _ := e.p["_ls"].(map[string]any)
	return ls["ip_scope"] == "public"
}

func (e ev) failedAuth() bool {
	return strings.HasPrefix(e.Action, "auth.") && e.outcome == "failure"
}

// Analyze runs every rule over a chronologically sorted, merged timeline.
func Analyze(rows []store.EventRow, from, to time.Time, p Params, streams []string) *Report {
	started := time.Now()
	evs := wrap(rows)
	r := &Report{From: from, To: to, Params: p.View(), EventsAnalyzed: len(rows), Streams: streams,
		Incidents: []Incident{}, Correlations: []Correlation{}}

	r.Series, r.Spikes = series(evs, from, to, p)
	r.Incidents = append(r.Incidents, bruteForce(evs, p)...)
	r.Incidents = append(r.Incidents, passwordSpray(evs, p)...)
	r.Incidents = append(r.Incidents, ipHopping(evs, p)...)
	r.Incidents = append(r.Incidents, privEscThenAccess(evs, p)...)
	sort.Slice(r.Incidents, func(i, j int) bool {
		if sevRank(r.Incidents[i].Severity) != sevRank(r.Incidents[j].Severity) {
			return sevRank(r.Incidents[i].Severity) > sevRank(r.Incidents[j].Severity)
		}
		return r.Incidents[i].Start.Before(r.Incidents[j].Start)
	})

	r.ContextWindows = contextWindows(evs, to)
	r.IncidentWindows, r.Correlations = correlate(r.Incidents, r.ContextWindows)
	r.DurationMs = float64(time.Since(started).Microseconds()) / 1000
	return r
}

// ---------------------------------------------------------------------------

func series(evs []ev, from, to time.Time, p Params) ([]Point, []Window) {
	if !to.After(from) || p.Bucket <= 0 {
		return []Point{}, []Window{}
	}
	n := int(to.Sub(from)/p.Bucket) + 1
	if n > 2000 {
		n = 2000
	}
	total := make([]int, n)
	failed := make([]int, n)
	for _, e := range evs {
		i := int(e.OccurredAt.Sub(from) / p.Bucket)
		if i < 0 || i >= n {
			continue
		}
		total[i]++
		if e.failedAuth() {
			failed[i]++
		}
	}
	k := max(1, int(p.Window/p.Bucket))
	sums := algo.TrailingSum(failed, k)
	peaks := algo.TrailingMax(failed, k) // monotonic deque, LC 239
	pts := make([]Point, n)
	var spikes []algo.Interval
	for i := range pts {
		t := from.Add(time.Duration(i) * p.Bucket)
		pts[i] = Point{T: t, Total: total[i], Failed: failed[i], WindowSum: sums[i], WindowPeak: peaks[i], Spike: sums[i] >= p.FailThreshold}
		if pts[i].Spike {
			spikes = append(spikes, algo.Interval{Start: t.UnixMilli(), End: t.Add(p.Bucket).UnixMilli()})
		}
	}
	out := []Window{}
	for _, iv := range algo.MergeIntervals(spikes) {
		out = append(out, Window{Kind: "spike", Label: "failed-auth spike", Start: time.UnixMilli(iv.Start).UTC(), End: time.UnixMilli(iv.End).UTC()})
	}
	return pts, out
}

func groupBy(evs []ev, keep func(ev) bool, key func(ev) string) (keys []string, groups map[string][]ev) {
	groups = map[string][]ev{}
	for _, e := range evs {
		if !keep(e) {
			continue
		}
		k := key(e)
		if k == "" {
			continue
		}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}
	sort.Strings(keys)
	return keys, groups
}

func stamps(es []ev) []int64 {
	ts := make([]int64, len(es))
	for i, e := range es {
		ts[i] = e.OccurredAt.UnixMilli()
	}
	return ts
}

func refs(es []ev, limit int) []Ref {
	out := make([]Ref, 0, min(len(es), limit))
	for i, e := range es {
		if i >= limit {
			break
		}
		out = append(out, e.ref())
	}
	return out
}

func distinct(es []ev, f func(ev) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range es {
		if v := f(e); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func id(parts ...any) string {
	h := sha1.Sum([]byte(fmt.Sprint(parts...)))
	return "inc-" + hex.EncodeToString(h[:4])
}

func bruteForce(evs []ev, p Params) []Incident {
	var out []Incident
	keys, groups := groupBy(evs, ev.failedAuth, func(e ev) string { return e.Actor })
	for _, actor := range keys {
		g := groups[actor]
		for _, b := range algo.FindBursts(stamps(g), p.Window.Milliseconds(), p.FailThreshold) {
			span := g[b.StartIdx : b.EndIdx+1]
			ips := distinct(span, func(e ev) string { return e.ip })
			sev := "high"
			if b.Peak >= 3*p.FailThreshold {
				sev = "critical"
			}
			// Did the attack eventually succeed? Look for a success right after.
			succeeded := ""
			for _, e := range evs {
				if e.Actor == actor && strings.HasPrefix(e.Action, "auth.") && e.outcome == "success" &&
					!e.OccurredAt.Before(span[len(span)-1].OccurredAt) && e.OccurredAt.Sub(span[len(span)-1].OccurredAt) <= p.Window {
					succeeded = fmt.Sprintf(" followed by a SUCCESSFUL login from %s at %s", e.ip, e.OccurredAt.UTC().Format("15:04:05"))
					sev = "critical"
					span = append(span, e)
					break
				}
			}
			out = append(out, Incident{
				ID: id("bf", actor, b.Start), Rule: "brute_force", Severity: sev, Actor: actor, SourceIPs: ips,
				Title:   fmt.Sprintf("Brute-force against %q", actor),
				Summary: fmt.Sprintf("%d failed logins (peak %d within %s) from %d IP(s)%s", b.EndIdx-b.StartIdx+1, b.Peak, p.Window, len(ips), succeeded),
				Start:   time.UnixMilli(b.Start).UTC(), End: span[len(span)-1].OccurredAt.UTC(), Count: b.EndIdx - b.StartIdx + 1, Peak: b.Peak,
				Technique: "Sliding window (two pointers) over sorted failure timestamps", Evidence: refs(span, 50),
			})
		}
	}
	return out
}

func passwordSpray(evs []ev, p Params) []Incident {
	var out []Incident
	keys, groups := groupBy(evs, ev.failedAuth, func(e ev) string { return e.ip })
	for _, ip := range keys {
		g := groups[ip]
		actors := make([]string, len(g))
		for i, e := range g {
			actors[i] = e.Actor
		}
		for _, b := range algo.DistinctBurst(stamps(g), actors, p.Window.Milliseconds(), p.SprayActors) {
			span := g[b.StartIdx : b.EndIdx+1]
			out = append(out, Incident{
				ID: id("spray", ip, b.Start), Rule: "password_spray", Severity: "high", SourceIPs: []string{ip},
				Title:   fmt.Sprintf("Password spray from %s", ip),
				Summary: fmt.Sprintf("%d different accounts failed login from one IP within %s", b.Peak, p.Window),
				Start:   time.UnixMilli(b.Start).UTC(), End: time.UnixMilli(b.End).UTC(), Count: len(span), Peak: b.Peak,
				Technique: "Sliding window + frequency map (distinct actors per IP)", Evidence: refs(span, 50),
			})
		}
	}
	return out
}

func ipHopping(evs []ev, p Params) []Incident {
	var out []Incident
	// Only public IPs count: DHCP churn inside the corporate network is noise.
	keys, groups := groupBy(evs, func(e ev) bool { return e.ip != "" && e.outcome != "failure" && e.public() }, func(e ev) string { return e.Actor })
	for _, actor := range keys {
		g := groups[actor]
		ips := make([]string, len(g))
		for i, e := range g {
			ips[i] = e.ip
		}
		for _, b := range algo.DistinctBurst(stamps(g), ips, p.IPWindow.Milliseconds(), p.IPDistinct) {
			span := g[b.StartIdx : b.EndIdx+1]
			list := distinct(span, func(e ev) string { return e.ip })
			out = append(out, Incident{
				ID: id("hop", actor, b.Start), Rule: "ip_hopping", Severity: "medium", Actor: actor, SourceIPs: list,
				Title:   fmt.Sprintf("Rapid source-IP shifts for %q", actor),
				Summary: fmt.Sprintf("%d distinct source IPs within %s (possible session hijack / token theft)", b.Peak, p.IPWindow),
				Start:   time.UnixMilli(b.Start).UTC(), End: time.UnixMilli(b.End).UTC(), Count: len(span), Peak: b.Peak,
				Technique: "Sliding window + frequency map (distinct IPs per actor)", Evidence: refs(span, 50),
			})
		}
	}
	return out
}

var escalationActions = map[string]bool{"iam.role.grant": true, "iam.policy.attach": true, "priv.escalate": true, "sudo.exec": true, "iam.user.promote": true}
var accessActions = map[string]bool{"data.export": true, "data.bulk_read": true, "db.dump": true, "storage.download": true, "data.delete": true}

func privEscThenAccess(evs []ev, p Params) []Incident {
	var out []Incident
	keys, groups := groupBy(evs, func(e ev) bool { return escalationActions[e.Action] || accessActions[e.Action] }, func(e ev) string { return e.Actor })
	for _, actor := range keys {
		g := groups[actor]
		// Two pointers: i walks escalations, j the first access at/after it.
		j := 0
		for i := range g {
			if !escalationActions[g[i].Action] {
				continue
			}
			j = max(j, i+1)
			for j < len(g) && !accessActions[g[j].Action] {
				j++
			}
			if j >= len(g) {
				break
			}
			if g[j].OccurredAt.Sub(g[i].OccurredAt) > p.EscalationWindow {
				continue
			}
			k := j
			var span = []ev{g[i]}
			for ; k < len(g) && g[k].OccurredAt.Sub(g[i].OccurredAt) <= p.EscalationWindow; k++ {
				if accessActions[g[k].Action] {
					span = append(span, g[k])
				}
			}
			role, _ := g[i].p["role"].(string)
			gap := g[j].OccurredAt.Sub(g[i].OccurredAt).Round(time.Second)
			out = append(out, Incident{
				ID: id("pe", actor, g[i].EventID), Rule: "privilege_escalation_then_data_access", Severity: "critical", Actor: actor,
				SourceIPs: distinct(span, func(e ev) string { return e.ip }),
				Title:     fmt.Sprintf("Privilege escalation then data access by %q", actor),
				Summary:   fmt.Sprintf("%s%s, then %d sensitive data operation(s) starting %s later (%s)", g[i].Action, roleSuffix(role), len(span)-1, gap, g[j].Action),
				Start:     g[i].OccurredAt.UTC(), End: span[len(span)-1].OccurredAt.UTC(), Count: len(span), Peak: len(span) - 1,
				Technique: "Two-pointer sequence matching on a time-sorted per-actor timeline", Evidence: refs(span, 50),
			})
			j = k
		}
	}
	return out
}

func roleSuffix(role string) string {
	if role == "" {
		return ""
	}
	return " (role " + role + ")"
}

// contextWindows pairs start/end events with a stack per (kind, id) so nested
// or overlapping windows are matched correctly; token lifetimes come from
// issue/revoke pairs or the declared TTL.
func contextWindows(evs []ev, to time.Time) []Window {
	type open struct {
		e     ev
		label string
		exp   time.Time
	}
	stacks := map[string][]open{}
	out := []Window{}
	label := func(e ev) string {
		s := e.Action
		for _, k := range []string{"service", "reason", "token_id"} {
			if v, ok := e.p[k].(string); ok && v != "" {
				s = v
				break
			}
		}
		if ver, ok := e.p["version"].(string); ok && ver != "" {
			s += " " + ver
		}
		return s
	}
	for _, e := range evs {
		kind, phase, ok := splitWindowAction(e.Action)
		if !ok {
			continue
		}
		wid, _ := e.p["window_id"].(string)
		if wid == "" {
			wid, _ = e.p["token_id"].(string)
		}
		key := kind + "/" + wid
		switch phase {
		case "start":
			o := open{e: e, label: label(e)}
			if ttl, ok := e.p["ttl_seconds"].(float64); ok && ttl > 0 {
				o.exp = e.OccurredAt.Add(time.Duration(ttl) * time.Second)
			}
			stacks[key] = append(stacks[key], o)
		case "end":
			st := stacks[key]
			if len(st) == 0 {
				continue
			}
			top := st[len(st)-1]
			stacks[key] = st[:len(st)-1]
			out = append(out, Window{Kind: kind, Label: top.label, Actor: ownerOf(kind, top.e), Start: top.e.OccurredAt.UTC(), End: e.OccurredAt.UTC()})
		}
	}
	for _, st := range stacks {
		for _, o := range st {
			end, open := to, true
			if !o.exp.IsZero() && !o.exp.After(to) {
				end, open = o.exp, false // token expired by its TTL
			}
			out = append(out, Window{Kind: kindOf(o.e.Action), Label: o.label, Actor: ownerOf(kindOf(o.e.Action), o.e), Start: o.e.OccurredAt.UTC(), End: end.UTC(), Open: open})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}

func ownerOf(kind string, e ev) string {
	if kind == "token" {
		return e.Actor
	}
	return ""
}

func kindOf(action string) string { k, _, _ := splitWindowAction(action); return k }

func splitWindowAction(a string) (kind, phase string, ok bool) {
	switch a {
	case "deploy.start":
		return "deploy", "start", true
	case "deploy.end", "deploy.finish":
		return "deploy", "end", true
	case "maintenance.start":
		return "maintenance", "start", true
	case "maintenance.end":
		return "maintenance", "end", true
	case "token.issue":
		return "token", "start", true
	case "token.revoke":
		return "token", "end", true
	}
	return "", "", false
}

func correlate(incs []Incident, ctx []Window) ([]Window, []Correlation) {
	ivs := make([]algo.Interval, len(incs))
	for i, in := range incs {
		ivs[i] = algo.Interval{Start: in.Start.UnixMilli(), End: in.End.UnixMilli(), Label: in.Rule}
	}
	merged := []Window{}
	for _, m := range algo.MergeIntervals(ivs) { // LC 56
		merged = append(merged, Window{Kind: "incident", Label: m.Label, Start: time.UnixMilli(m.Start).UTC(), End: time.UnixMilli(m.End).UTC()})
	}
	cv := make([]algo.Interval, len(ctx))
	for i, w := range ctx {
		cv[i] = algo.Interval{Start: w.Start.UnixMilli(), End: w.End.UnixMilli()}
	}
	corr := []Correlation{}
	for _, pr := range algo.Intersections(ivs, cv) { // LC 986 sweep
		in, w := incs[pr.A], ctx[pr.B]
		if w.Actor != "" && w.Actor != in.Actor {
			continue // a token only explains incidents involving its owner
		}
		corr = append(corr, Correlation{IncidentID: in.ID, Incident: in.Title, Context: w,
			OverlapFrom: time.UnixMilli(pr.Overlap.Start).UTC(), OverlapTo: time.UnixMilli(pr.Overlap.End).UTC(), Hint: hint(in, w)})
	}
	return merged, corr
}

func hint(in Incident, w Window) string {
	switch w.Kind {
	case "deploy":
		return fmt.Sprintf("Started during deployment %q: check whether the release changed auth/rate-limit config", w.Label)
	case "maintenance":
		return fmt.Sprintf("Overlaps maintenance window %q: alerting or MFA may have been relaxed", w.Label)
	case "token":
		return fmt.Sprintf("Token %q was live during this incident: candidate for revocation", w.Label)
	}
	return "Overlapping context window"
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
