package stream

import (
	"fmt"
	"math/rand"
	"runtime"
	"runtime/debug"
	"sort"
	"testing"
	"time"
)

var base = time.Unix(1_796_000_000, 0).UTC()

func fail(actor, ip string, occurred, ingested time.Time) Event {
	return Event{Stream: "auth", Actor: actor, Action: "auth.login", Attrs: map[string]string{"outcome": "failure", "source_ip": ip}, Occurred: occurred, Ingested: ingested}
}

func ev(actor, action, outcome string, occurred, ingested time.Time) Event {
	return Event{Stream: "s", Actor: actor, Action: action, Attrs: map[string]string{"outcome": outcome}, Occurred: occurred, Ingested: ingested}
}

func kinds(outs []Output, kind, key string) []Output {
	var r []Output
	for _, o := range outs {
		if o.Kind == kind && (key == "" || o.Key == key) {
			r = append(r, o)
		}
	}
	return r
}

// A credential-stuffing source hidden in a botnet flood: 500,000 rotating IPs
// with one failure each, out of order by up to 290 s. The one real heavy
// source is reported; no rotating IP is; memory stays bounded.
func TestHeavyHitterInBotnetFloodOutOfOrder(t *testing.T) {
	e := NewEngine(DefaultConfig())
	rng := rand.New(rand.NewSource(4))
	var outs []Output
	const n = 600_000
	for i := 0; i < n; i++ {
		now := base.Add(time.Duration(i) * time.Millisecond) // 1,000 events/s of ingest
		occurred := now.Add(-time.Duration(rng.Intn(290_000)) * time.Millisecond)
		ip, user := fmt.Sprintf("10.%d.%d.%d", i/65536%256, i/256%256, i%256), fmt.Sprintf("u%d", rng.Intn(100000))
		if i%500 == 0 { // the attacker: 1 in 500 events, ~120 per 5 minutes
			ip, user = "203.0.113.66", "admin"
		}
		outs = append(outs, e.Process(fail(user, ip, occurred, now))...)
	}
	hits := kinds(outs, "heavy_hitter", "")
	keys := map[string]bool{}
	for _, h := range hits {
		keys[h.Key] = true
	}
	if !keys["ip:203.0.113.66"] || !keys["user:admin"] {
		t.Fatalf("attacker not reported; reported %v", keys)
	}
	if len(keys) != 2 {
		t.Fatalf("false positives: %v", keys)
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapAlloc > 64<<20 {
		t.Fatalf("heap %d MiB after 500k distinct IPs, limit 64 MiB", ms.HeapAlloc>>20)
	}
	t.Logf("%d events, heavy hitters %v, heap %d MiB live, P99.5 lateness %s", n, keys, ms.HeapAlloc>>20, e.LatenessP995().Round(time.Second))
}

// Steady traffic (lateness ~1 s), then late events for already emitted
// windows: within L they correct the result (retract + update, or a late
// alert); beyond L they are counted anyway and reported as delayed shipping.
func TestRetractionsAndDelayedShipping(t *testing.T) {
	cfg := DefaultConfig()
	e := NewEngine(cfg)
	var outs []Output
	now := base
	tick := func(d time.Duration) { // background traffic, 1 s late
		for end := now.Add(d); now.Before(end); now = now.Add(100 * time.Millisecond) {
			outs = append(outs, e.Process(ev("bg", "data.read", "success", now.Add(-time.Second), now))...)
		}
	}
	tick(10 * time.Minute)
	// "carol" fails 60 times, on time: alert.
	for i := range 60 {
		outs = append(outs, e.Process(fail("carol", "198.51.100.7", now.Add(-time.Second+time.Duration(i)*time.Millisecond), now))...)
	}
	tick(30 * time.Second)
	if len(kinds(outs, "heavy_hitter", "user:carol")) != 1 {
		t.Fatalf("carol not reported once: %v", kinds(outs, "heavy_hitter", "user:carol"))
	}
	// 10 more of carol's failures arrive 20 s late (behind W, within L).
	outs = outs[:0]
	for i := range 10 {
		outs = append(outs, e.Process(fail("carol", "198.51.100.7", now.Add(-20*time.Second+time.Duration(i)*time.Millisecond), now))...)
	}
	tick(5 * time.Second)
	if len(kinds(outs, "retract", "user:carol")) == 0 || len(kinds(outs, "update", "user:carol")) == 0 {
		t.Fatalf("no retraction/update for carol's late events: %+v", outs)
	}
	// "dave": 49 on time (below 50), then 5 late: a late alert for the past window.
	outs = outs[:0]
	for range 49 {
		outs = append(outs, e.Process(fail("dave", "198.51.100.8", now.Add(-time.Second), now))...)
	}
	tick(10 * time.Second)
	for range 5 {
		outs = append(outs, e.Process(fail("dave", "198.51.100.8", now.Add(-8*time.Second), now))...)
	}
	tick(5 * time.Second)
	lateAlert := false
	for _, o := range kinds(outs, "heavy_hitter", "user:dave") {
		lateAlert = lateAlert || o.Late
	}
	if !lateAlert {
		t.Fatalf("dave: want a late alert for an already emitted window, got %+v", kinds(outs, "heavy_hitter", "user:dave"))
	}
	// "erin": 60 failures shipped 6 minutes late (beyond L = 300 s).
	outs = outs[:0]
	for i := range 60 {
		outs = append(outs, e.Process(fail("erin", "198.51.100.9", now.Add(-6*time.Minute+time.Duration(i)*time.Second), now))...)
	}
	tick(5 * time.Second)
	if len(kinds(outs, "late_beyond_horizon", "")) == 0 {
		t.Fatal("6-minute delayed shipping not reported")
	}
	if len(kinds(outs, "heavy_hitter", "user:erin")) == 0 {
		t.Fatal("the delayed burst escaped the 5-minute window threshold")
	}
	t.Logf("stats %+v", e.Stats)
}

// Kill chains embedded in benign noise across streams, arriving out of order
// by up to 290 s: every real chain found once (100% recall); partial chains,
// wrong order and 9 failures instead of 10: none.
func TestKillChainRecallOutOfOrder(t *testing.T) {
	e := NewEngine(DefaultConfig())
	rng := rand.New(rand.NewSource(5))
	type item struct{ ev Event }
	var evs []Event
	chain := func(actor string, t0 time.Time, fails int, steps []string) {
		at := t0
		for i := 0; i < fails; i++ {
			evs = append(evs, ev(actor, "auth.login", "failure", at, at))
			at = at.Add(time.Duration(1+rng.Intn(20)) * time.Second)
		}
		for _, s := range steps {
			at = at.Add(time.Duration(30+rng.Intn(300)) * time.Second) // slow burn
			outcome := "success"
			evs = append(evs, ev(actor, s, outcome, at, at))
		}
	}
	const real = 200
	for i := range real {
		chain(fmt.Sprintf("victim-%d", i), base.Add(time.Duration(rng.Intn(3600))*time.Second), 10+rng.Intn(5), []string{"auth.login", "iam.role.grant", "data.export"})
	}
	for i := range 200 { // decoys
		t0 := base.Add(time.Duration(rng.Intn(3600)) * time.Second)
		switch i % 3 {
		case 0:
			chain(fmt.Sprintf("decoy-a%d", i), t0, 12, []string{"auth.login", "iam.role.grant"}) // no export
		case 1:
			chain(fmt.Sprintf("decoy-b%d", i), t0, 12, []string{"auth.login", "data.export", "iam.role.grant"}) // wrong order
		case 2:
			chain(fmt.Sprintf("decoy-c%d", i), t0, 9, []string{"auth.login", "iam.role.grant", "data.export"}) // 9 failures
		}
	}
	for i := 0; i < 200_000; i++ { // benign administrative noise, other actors and the victims
		actor := fmt.Sprintf("staff-%d", rng.Intn(3000))
		if i%10 == 0 {
			actor = fmt.Sprintf("victim-%d", rng.Intn(real))
		}
		at := base.Add(time.Duration(rng.Intn(4*3600)) * time.Second)
		evs = append(evs, ev(actor, []string{"data.read", "deploy.start", "auth.token.use"}[rng.Intn(3)], "success", at, at))
	}
	// Arrival order: event time plus a random delay of up to 290 s.
	for i := range evs {
		evs[i].Ingested = evs[i].Occurred.Add(time.Duration(rng.Intn(290_000)) * time.Millisecond)
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].Ingested.Before(evs[j].Ingested) })
	found := map[string]int{}
	shuffled := 0
	for _, x := range evs {
		for _, o := range kinds(e.Process(x), "kill_chain", "") {
			found[o.Key]++
			if o.Chain.Shuffled {
				shuffled++
			}
		}
	}
	for i := range real {
		if n := found[fmt.Sprintf("victim-%d", i)]; n != 1 {
			t.Fatalf("victim-%d detected %d times, want 1", i, n)
		}
	}
	if len(found) != real {
		t.Fatalf("%d actors flagged, want %d (decoys flagged)", len(found), real)
	}
	t.Logf("%d/%d chains found (%d completed by an out-of-order event), 0 decoys, %d events", len(found), real, shuffled, len(evs))
}

// Throughput on one core and the heap ceiling, under the spec's flood mix.
func TestThroughputAndMemoryOneCore(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	// A production process sets GOMEMLIMIT; the test does the same, then checks
	// the sampled heap really stays under the spec ceiling.
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(56 << 20))
	debug.FreeOSMemory()
	e := NewEngine(DefaultConfig())
	rng := rand.New(rand.NewSource(6))
	const n = 2_000_000
	evs := make([]Event, 0, 4096)
	var peak uint64
	var ms runtime.MemStats
	var elapsed time.Duration
	for i := 0; i < n; i += 4096 {
		evs = evs[:0]
		for j := 0; j < 4096; j++ {
			k := i + j
			now := base.Add(time.Duration(k) * 4 * time.Microsecond) // 250,000 events/s of ingest time
			occurred := now.Add(-time.Duration(rng.Intn(290_000)) * time.Millisecond)
			ip := fmt.Sprintf("10.%d.%d.%d", k/65536%256, k/256%256, k%256)
			if k%3 == 0 {
				evs = append(evs, ev(fmt.Sprintf("s%d", k%5000), "data.read", "success", occurred, now))
			} else {
				evs = append(evs, fail(fmt.Sprintf("u%d", k%100000), ip, occurred, now))
			}
		}
		start := time.Now()
		for _, x := range evs {
			e.Process(x)
		}
		elapsed += time.Since(start)
		if i%(16*4096) == 0 {
			runtime.ReadMemStats(&ms)
			peak = max(peak, ms.HeapAlloc)
		}
	}
	rate := float64(n) / elapsed.Seconds()
	t.Logf("one core: %d events in %s = %.0f events/s; peak sampled heap %d MiB", n, elapsed.Round(time.Millisecond), rate, peak>>20)
	if peak > 64<<20 {
		t.Fatalf("heap %d MiB > 64 MiB", peak>>20)
	}
	if rate < 250_000 {
		t.Fatalf("%.0f events/s on one core, spec 250,000", rate)
	}
}
