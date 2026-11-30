// Command dst runs the v2 deterministic simulation and chaos suite (section 6)
// and prints one report. Every run is reproducible from its seed.
//
//	go run ./cmd/dst                      # the spec's sizes
//	go run ./cmd/dst -seed 42 -only disk  # replay one seed of one class
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"logsentinel/internal/dst"
)

func main() {
	seeds := flag.Uint64("seeds", 1000, "seeds for the disk and equivocation classes")
	pseeds := flag.Uint64("partition-seeds", 300, "seeds for the partition class")
	flood := flag.Int("flood", 10_000_000, "events in the telemetry flood")
	one := flag.Uint64("seed", 0, "run only this seed")
	only := flag.String("only", "", "disk | partition | equivocation | flood")
	flag.Parse()
	failed := false
	run := func(name string) bool { return *only == "" || *only == name }
	rng := func(n uint64) (uint64, uint64) {
		if *one != 0 {
			return *one, *one
		}
		return 1, n
	}
	report := func(class, crit, result string, err error) {
		status := "PASS"
		if err != nil {
			status, failed = "FAIL: "+err.Error(), true
		}
		fmt.Printf("\n%s\n  criterion: %s\n  result:    %s\n  %s\n", class, crit, result, status)
	}
	fmt.Println("LogSentinel v2 - deterministic simulation & chaos suite (section 6)")

	if run("disk") {
		t0 := time.Now()
		a, b := rng(*seeds)
		var acked, cut, kept, damaged, scrub int
		var repaired int64
		var slowest time.Duration
		var err error
		for s := a; s <= b && err == nil; s++ {
			r := dst.RunDisk(s)
			if r.Err != nil {
				err = fmt.Errorf("seed %d: %w", s, r.Err)
			}
			acked += r.Acked
			if r.Inflight > 0 {
				cut++
				if r.InflightKept {
					kept++
				}
			}
			damaged, repaired, scrub = damaged+r.PagesDamaged, repaired+r.Repaired, scrub+r.Scrubbed
			slowest = max(slowest, r.SlowestRepair)
		}
		if err == nil && slowest > 50*time.Millisecond {
			err = fmt.Errorf("slowest repair %v", slowest)
		}
		report(fmt.Sprintf("1. Torn disk & bit rot (%d seeds, %s)", b-a+1, time.Since(t0).Round(time.Second)),
			"zero acknowledged events lost; unacknowledged tail truncated; bit rot repaired from parity within 50 ms",
			fmt.Sprintf("%d acknowledged events, 0 lost; %d commits cut by power loss (%d kept whole, %d rolled back); %d pages rotted: %d repaired on the read path, %d at restart scrub; slowest repair %v",
				acked, cut, kept, cut-kept, damaged, repaired, scrub, slowest.Round(time.Microsecond)), err)
	}
	if run("partition") {
		t0 := time.Now()
		a, b := rng(*pseeds)
		var events, timeouts, conflicts, dups, fixes, dropped, heads, proofs int
		var rot uint64
		var err error
		for s := a; s <= b && err == nil; s++ {
			r := dst.RunPartition(s)
			if r.Err != nil {
				err = fmt.Errorf("seed %d (%s): %w", s, r.Mode, r.Err)
			}
			events, timeouts, conflicts, dups = events+r.Events, timeouts+r.Timeouts, conflicts+r.Conflicts, dups+r.DupsReported
			fixes, dropped, heads, proofs, rot = fixes+r.ClockFixes, dropped+r.Dropped, heads+r.Heads, proofs+r.ConsistencyChecks, rot+r.Rotations
		}
		report(fmt.Sprintf("2. Asymmetric network partition (%d seeds, %s)", b-a+1, time.Since(t0).Round(time.Second)),
			"zero duplicate sequence numbers; strict linearizability of MMR roots; consistency proofs hold across healed partitions",
			fmt.Sprintf("%d events stored exactly once, sequences gap-free; %d messages dropped, %d timeouts and retries across nodes; %d mutated retries refused as idempotency conflicts, %d duplicate events dropped; %d clock corrections (+-45 s skew); %d key rotations; %d signed heads, %d consistency proofs verified",
				events, dropped, timeouts, conflicts, dups, fixes, rot, heads, proofs), err)
	}
	if run("equivocation") {
		t0 := time.Now()
		a, b := rng(*seeds)
		var attacks, honest, maxH, maxR int
		var err error
		for s := a; s <= b && err == nil; s++ {
			r := dst.RunEquivocation(s)
			if r.Err != nil {
				err = fmt.Errorf("seed %d: %w", s, r.Err)
			}
			if r.Attack {
				attacks++
			} else {
				honest++
			}
			maxH, maxR = max(maxH, r.Hashes), max(maxR, r.Rounds)
		}
		report(fmt.Sprintf("3. Equivocation / split view (%d seeds, %s)", b-a+1, time.Since(t0).Round(time.Second)),
			"auditors exchange gossiped tree heads and prove equivocation in O(log N) hashes",
			fmt.Sprintf("%d split views proven (signed heads + two inclusion proofs at the exact fork leaf, <= %d hashes, <= %d rounds); %d honest logs, 0 accused; tampered evidence rejected",
				attacks, maxH, maxR, honest), err)
	}
	if run("flood") {
		t0 := time.Now()
		r := dst.RunFlood(max(*one, 1), *flood, 300)
		report(fmt.Sprintf("4. Adversarial telemetry flood (%d events, %s)", r.Events, time.Since(t0).Round(time.Second)),
			"heap never above 64 MiB; 100% recall on embedded kill chains; P99 ingest latency < 15 ms",
			fmt.Sprintf("%d/%d kill chains found, %d false; peak sampled heap %d MiB; P99 per 256-event micro-batch %v (upper bound per event); %.0f events/s on one goroutine",
				r.Found, r.Chains, r.FalseChains, r.PeakHeapMiB, r.P99, r.Rate), r.Err)
	}
	if failed {
		fmt.Println("\nRESULT: FAILED")
		os.Exit(1)
	}
	fmt.Println("\nRESULT: ALL FAULT CLASSES PASS")
}
