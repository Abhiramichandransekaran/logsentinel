package dst

import (
	"container/heap"
	"fmt"
	"math/bits"
	"runtime"
	"runtime/debug"
	"strconv"
	"time"

	"logsentinel/internal/stream"
)

// Fault class 4: adversarial telemetry flood.
//
// N synthetic events at 250,000 events/s of simulated ingest time: about 70%
// brute-force failed logins from high-cardinality sources (random IPv4
// addresses, millions of user names), the rest legitimate traffic, every
// event with occurred = ingest + dt, dt uniform in [-290 s, 0]. Embedded in it:
// complete kill chains (>= 10 failures -> success -> iam.role.grant ->
// data.export), each step with its own random arrival delay. The Module III
// engine processes everything on one goroutine with the process memory limit
// set to 56 MiB (GOMEMLIMIT); heap is sampled throughout.

// FloodResult is the outcome of one flood run.
type FloodResult struct {
	Seed          uint64
	Events        int
	Chains, Found int
	FalseChains   int
	PeakHeapMiB   uint64
	P99, Max      time.Duration // per 256-event micro-batch: an upper bound per event
	Rate          float64       // events per second of real processing time
	HeavyHitters  int
	Err           error
}

type pending struct {
	at time.Time
	ev stream.Event
}

type pq []pending

func (p pq) Len() int           { return len(p) }
func (p pq) Less(i, j int) bool { return p[i].at.Before(p[j].at) }
func (p pq) Swap(i, j int)      { p[i], p[j] = p[j], p[i] }
func (p *pq) Push(x any)        { *p = append(*p, x.(pending)) }
func (p *pq) Pop() any          { x := (*p)[len(*p)-1]; *p = (*p)[:len(*p)-1]; return x }

// RunFlood runs fault class 4 with n events and the given number of chains.
func RunFlood(seed uint64, n, chains int) (r FloodResult) {
	r.Seed, r.Chains = seed, chains
	s := NewSim(seed, 64)
	rng := s.Rng
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(56 << 20))
	runtime.GC()

	const tick = 4 * time.Microsecond // 250,000 events/s of ingest time
	t0 := s.Now
	span := time.Duration(n) * tick
	lag := func() time.Duration { return time.Duration(rng.Int64N(int64(290 * time.Second))) }

	// The embedded kill chains, ordered by their (random) arrival time.
	var q pq
	victims := map[string]bool{}
	for c := 0; c < chains; c++ {
		actor := "victim-" + strconv.Itoa(c)
		victims[actor] = true
		chainSpan := 3 * time.Minute
		earliest, latest := -250*time.Second, span-chainSpan
		if latest < earliest {
			latest = earliest
		}
		at := t0.Add(earliest + time.Duration(rng.Int64N(int64(latest-earliest)+1)))
		add := func(action, outcome string, occurred time.Time) {
			lo := occurred
			if lo.Before(t0) {
				lo = t0
			}
			hi := occurred.Add(290 * time.Second)
			if end := t0.Add(span); hi.After(end) {
				hi = end
			}
			arrive := lo.Add(time.Duration(rng.Int64N(int64(hi.Sub(lo)) + 1)))
			heap.Push(&q, pending{arrive, stream.Event{Stream: "auth", Actor: actor, Action: action,
				Attrs: map[string]string{"outcome": outcome, "source_ip": "198.51.100." + strconv.Itoa(c%250)}, Occurred: occurred, Ingested: arrive}})
		}
		for i := 0; i < 10+rng.IntN(5); i++ {
			add("auth.login", "failure", at)
			at = at.Add(time.Duration(1+rng.IntN(5)) * time.Second)
		}
		for _, step := range []string{"auth.login", "iam.role.grant", "data.export"} {
			at = at.Add(time.Duration(10+rng.IntN(40)) * time.Second)
			add(step, "success", at)
		}
	}

	eng := stream.NewEngine(stream.DefaultConfig())
	var hist [64]uint64 // latency histogram, power-of-two nanosecond buckets
	var ms runtime.MemStats
	attrs := map[string]string{} // reused: the engine does not keep it
	found := map[string]bool{}
	var busy time.Duration
	// Latency is timed per micro-batch of 256 events: the Windows clock is too
	// coarse for one 2 us call, and every event of a batch is done within the
	// batch time, so the batch P99 bounds the per-event P99 from above.
	const micro = 256
	var inBatch int
	batchStart := time.Now()
	var batches uint64
	process := func(ev stream.Event) {
		outs := eng.Process(ev)
		if inBatch++; inBatch == micro {
			d := time.Since(batchStart)
			busy += d
			hist[bits.Len64(uint64(d))]++
			batches++
			r.Max = max(r.Max, d)
			inBatch, batchStart = 0, time.Now()
		}
		for _, o := range outs {
			switch o.Kind {
			case "kill_chain":
				if victims[o.Key] {
					found[o.Key] = true
				} else {
					r.FalseChains++
				}
			case "heavy_hitter":
				r.HeavyHitters++
			}
		}
		r.Events++
	}
	ipBuf := make([]byte, 0, 16)
	for i := 0; i < n; i++ {
		now := t0.Add(time.Duration(i) * tick)
		for q.Len() > 0 && !q[0].at.After(now) {
			process(heap.Pop(&q).(pending).ev)
		}
		ev := stream.Event{Stream: "auth", Occurred: now.Add(-lag()), Ingested: now, Attrs: attrs}
		if rng.IntN(10) < 7 { // brute force from a botnet
			ip := rng.Uint32()
			ipBuf = strconv.AppendUint(ipBuf[:0], uint64(ip>>24), 10)
			for _, b := range []uint32{ip >> 16 & 255, ip >> 8 & 255, ip & 255} {
				ipBuf = strconv.AppendUint(append(ipBuf, '.'), uint64(b), 10)
			}
			attrs["outcome"], attrs["source_ip"] = "failure", string(ipBuf)
			ev.Actor, ev.Action = "user"+strconv.Itoa(rng.IntN(5_000_000)), "auth.login"
		} else { // legitimate traffic
			attrs["outcome"], attrs["source_ip"] = "success", "10.0.0."+strconv.Itoa(rng.IntN(250))
			ev.Actor, ev.Action = "staff"+strconv.Itoa(rng.IntN(5000)), []string{"data.read", "auth.login", "deploy.start"}[rng.IntN(3)]
		}
		process(ev)
		if i%65536 == 0 {
			pause := time.Now()
			runtime.ReadMemStats(&ms)
			r.PeakHeapMiB = max(r.PeakHeapMiB, ms.HeapAlloc>>20)
			batchStart = batchStart.Add(time.Since(pause)) // the probe is not ingest work
		}
	}
	for q.Len() > 0 {
		process(heap.Pop(&q).(pending).ev)
	}
	runtime.ReadMemStats(&ms)
	r.PeakHeapMiB = max(r.PeakHeapMiB, ms.HeapAlloc>>20)
	r.Found = len(found)
	r.Rate = float64(r.Events) / busy.Seconds()
	var cum uint64
	for b, c := range hist {
		cum += c
		if cum*100 >= batches*99 {
			r.P99 = time.Duration(1) << b // upper edge of the bucket holding the 99th percentile
			break
		}
	}
	switch {
	case r.Found != chains:
		r.Err = fmt.Errorf("recall %d/%d kill chains", r.Found, chains)
	case r.FalseChains > 0:
		r.Err = fmt.Errorf("%d kill chains reported for actors without one", r.FalseChains)
	case r.PeakHeapMiB > 64:
		r.Err = fmt.Errorf("heap reached %d MiB (limit 64)", r.PeakHeapMiB)
	case r.P99 > 15*time.Millisecond:
		r.Err = fmt.Errorf("P99 processing latency %v (limit 15 ms)", r.P99)
	}
	return r
}
