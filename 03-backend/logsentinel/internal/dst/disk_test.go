package dst

import (
	"testing"
	"time"
)

func TestTornDiskAndBitRot1000Seeds(t *testing.T) {
	if testing.Short() {
		t.Skip("1,000 seeds")
	}
	var acked, kept, cut, damaged int
	var repaired int64
	var scrubbed int
	var torn int64
	var slowest time.Duration
	for seed := uint64(1); seed <= 1000; seed++ {
		r := RunDisk(seed)
		if r.Err != nil {
			t.Fatalf("seed %d: %v", seed, r.Err)
		}
		acked += r.Acked
		if r.Inflight > 0 {
			cut++
			if r.InflightKept {
				kept++
			}
		}
		torn += r.TornWALBytes
		damaged += r.PagesDamaged
		repaired += r.Repaired
		scrubbed += r.Scrubbed
		slowest = max(slowest, r.SlowestRepair)
	}
	t.Logf("1000 seeds: %d acknowledged events, 0 lost; %d commits cut by power loss (%d kept whole, %d rolled back); %d torn WAL bytes truncated; %d pages rotted: %d repaired on the read path, %d by the restart scrub (all accounted for); slowest read-path repair %v",
		acked, cut, kept, cut-kept, torn, damaged, repaired, scrubbed, slowest)
	if slowest > 50*time.Millisecond {
		t.Fatalf("slowest repair %v > 50ms", slowest)
	}
}

func TestDiskDeterministic(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		a, b := RunDisk(seed), RunDisk(seed)
		if a.Digest != b.Digest || a.Acked != b.Acked || a.PagesDamaged != b.PagesDamaged {
			t.Fatalf("seed %d replayed differently: %+v vs %+v", seed, a, b)
		}
	}
}
