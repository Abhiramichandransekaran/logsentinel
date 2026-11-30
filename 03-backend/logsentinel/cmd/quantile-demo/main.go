// Command quantile-demo shows LogSentinel v2 Module IV working: the
// out-of-order sliding window quantile engine in internal/algo.
//
//	go run ./cmd/quantile-demo            # walkthrough + correctness + 1e6 timing
//	go run ./cmd/quantile-demo -n 200000  # smaller timing run
//
// It prints three sections: a step-by-step walkthrough with a late event and
// a retraction, a cross-check of the engine against a brute-force recompute
// on random out-of-order streams, and the 1,000,000-event timing against the
// spec's 1.5 s limit.
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"logsentinel/internal/algo"
)

func main() {
	n := flag.Int("n", 1_000_000, "events in each timing run")
	streams := flag.Int("streams", 1000, "random streams in the correctness check")
	flag.Parse()

	banner("LogSentinel v2 - Module IV: out-of-order sliding window quantile")
	fmt.Println("After every arrival: watermark Wmax = max(t seen) - L, window = [Wmax - W, Wmax].")
	fmt.Println("Reports: max score, lower median, count of scores > 2 x median. Integer maths only.")

	walkthrough()
	ok := correctness(*streams)
	ok = timing(*n) && ok

	banner("Result")
	if ok {
		fmt.Println("ALL CHECKS PASSED")
		return
	}
	fmt.Println("SOME CHECKS FAILED")
	os.Exit(1)
}

func banner(s string) {
	fmt.Printf("\n%s\n%s\n", s, strings.Repeat("=", len(s)))
}

// walkthrough replays a small stream with W = 10, L = 0 and prints the
// window after each step.
func walkthrough() {
	banner("1. Walkthrough (W = 10 ms, L = 0)")
	q := algo.NewQuantileWindow(10, 0)
	type step struct {
		label   string
		t, v    int64
		id      string
		retract bool
	}
	steps := []step{
		{"arrives", 5, 40, "a", false},
		{"arrives", 12, 10, "b", false},
		{"arrives LATE (t=3 < 12)", 3, 90, "c", false},
		{"arrives", 14, 300, "d", false},
		{"too late: t=1 < Wmax-W=4", 1, 70, "e", false},
		{"retracted", 0, 0, "d", true},
	}
	var seen = map[string][2]int64{}
	var maxT int64 = -1
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "event\t(t, score)\twhat happens\twindow\tscores in window\tmax\tmedian\t> 2 x median")
	for _, s := range steps {
		var st algo.WindowStats
		if s.retract {
			st, _ = q.Retract(s.id)
			delete(seen, s.id)
		} else {
			st, _ = q.Add(s.t, s.v, s.id)
			seen[s.id] = [2]int64{s.t, s.v}
			maxT = max(maxT, s.t)
		}
		hi := maxT
		lo := hi - 10
		var in []int64
		for _, e := range seen {
			if e[0] >= lo && e[0] <= hi {
				in = append(in, e[1])
			}
		}
		slices.Sort(in)
		tv := fmt.Sprintf("(%d, %d)", s.t, s.v)
		if s.retract {
			tv = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t[%d, %d]\t%v\t%d\t%d\t%d\n", s.id, tv, s.label, lo, hi, in, st.Max, st.Median, st.Above)
	}
	tw.Flush()
	fmt.Println("Late event c still lands inside the window and changes the answer; e is too old and is ignored.")
}

// correctness compares every answer of the engine with a brute-force
// recompute (filter, sort, count) on random out-of-order streams.
func correctness(streams int) bool {
	banner("2. Correctness: engine vs brute-force recompute")
	answers, mismatches := 0, 0
	start := time.Now()
	for s := 0; s < streams; s++ {
		rng := rand.New(rand.NewPCG(uint64(s), 7))
		w := []int64{0, 50, 1000}[s%3]
		lag := []int64{0, 30, 400}[(s/3)%3]
		q := algo.NewQuantileWindow(w, lag)
		type ev struct {
			t, v int64
			id   string
		}
		var seen []ev
		var maxT int64 = -1
		for i := 0; i < 300; i++ {
			var got algo.WindowStats
			if len(seen) > 0 && rng.IntN(5) == 0 {
				j := rng.IntN(len(seen))
				got, _ = q.Retract(seen[j].id)
				seen = slices.Delete(seen, j, j+1)
			} else {
				e := ev{rng.Int64N(5001), rng.Int64N(algo.MaxScore + 1), fmt.Sprintf("e%d", i)}
				seen = append(seen, e)
				maxT = max(maxT, e.t)
				got, _ = q.Add(e.t, e.v, e.id)
			}
			// brute force
			hi := maxT - lag
			var vs []int64
			for _, e := range seen {
				if e.t >= hi-w && e.t <= hi {
					vs = append(vs, e.v)
				}
			}
			want := algo.WindowStats{Max: -1, Median: -1}
			if len(vs) > 0 {
				slices.Sort(vs)
				want = algo.WindowStats{Max: vs[len(vs)-1], Median: vs[(len(vs)-1)/2], Active: len(vs)}
				for _, v := range vs {
					if v > 2*want.Median {
						want.Above++
					}
				}
			}
			answers++
			if got != want {
				mismatches++
			}
		}
	}
	fmt.Printf("%d random streams (arrivals out of order, 20%% retractions), %d answers checked in %v\n",
		streams, answers, time.Since(start).Round(time.Millisecond))
	fmt.Printf("mismatches: %d\n", mismatches)
	return mismatches == 0
}

// timing runs n events through the engine in two shapes and compares the
// time with the spec's 1.5 s limit.
func timing(n int) bool {
	banner(fmt.Sprintf("3. Performance: %d events, limit 1.5 s", n))
	cases := []struct {
		name      string
		w, lag    int64
		lateShare float64
		shuffle   bool
	}{
		{"production shape: W=5min, L=5min, 15% up to 15min late", 300_000, 300_000, 0.15, false},
		{"worst case: whole stream in window, random order", 1_000_000_000, 0, 0, true},
	}
	ok := true
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "scenario\ttime\tper event\tpeak window size K\tresult")
	for _, c := range cases {
		ts, vs, ids := stream(n, c.lateShare, 900_000, c.shuffle)
		q := algo.NewQuantileWindow(c.w, c.lag)
		peak := 0
		start := time.Now()
		for i := range ts {
			st, _ := q.Add(ts[i], vs[i], ids[i])
			peak = max(peak, st.Active)
		}
		el := time.Since(start)
		res := "PASS"
		if el > 1500*time.Millisecond {
			res, ok = "FAIL", false
		}
		fmt.Fprintf(tw, "%s\t%v\t%d ns\t%d\t%s\n", c.name, el.Round(time.Millisecond), el.Nanoseconds()/int64(n), peak, res)
	}
	tw.Flush()
	return ok
}

// stream builds n events with times spread over [0, 1e9] ms and scores in
// [0, 1e9]; lateShare of them arrive up to maxLate ms late, or the whole
// arrival order is shuffled.
func stream(n int, lateShare float64, maxLate int64, shuffle bool) (ts, vs []int64, ids []string) {
	rng := rand.New(rand.NewPCG(42, 4242))
	type ev struct {
		t, v, arrive int64
		id           string
	}
	evs := make([]ev, n)
	step := int64(1_000_000_000) / int64(n)
	for i := range evs {
		t := int64(i)*step + rng.Int64N(step)
		arrive := t
		if rng.Float64() < lateShare {
			arrive += rng.Int64N(maxLate + 1)
		}
		evs[i] = ev{t, rng.Int64N(algo.MaxScore + 1), arrive, fmt.Sprintf("ev-%07d", i)}
	}
	if shuffle {
		rng.Shuffle(n, func(i, j int) { evs[i], evs[j] = evs[j], evs[i] })
	} else {
		slices.SortStableFunc(evs, func(a, b ev) int { return int(a.arrive - b.arrive) })
	}
	ts, vs, ids = make([]int64, n), make([]int64, n), make([]string, n)
	for i, e := range evs {
		ts[i], vs[i], ids[i] = e.t, e.v, e.id
	}
	return ts, vs, ids
}
