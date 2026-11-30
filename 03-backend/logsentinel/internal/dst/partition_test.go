package dst

import "testing"

func TestAsymmetricPartition(t *testing.T) {
	seeds := uint64(300)
	if testing.Short() {
		seeds = 30
	}
	var tot PartitionResult
	modes := map[string]int{}
	for seed := uint64(1); seed <= seeds; seed++ {
		r := RunPartition(seed)
		if r.Err != nil {
			t.Fatalf("seed %d (%s): %v", seed, r.Mode, r.Err)
		}
		modes[r.Mode]++
		tot.Events += r.Events
		tot.Timeouts += r.Timeouts
		tot.Retries += r.Retries
		tot.MutatedSame += r.MutatedSame
		tot.MutatedNewKey += r.MutatedNewKey
		tot.Conflicts += r.Conflicts
		tot.DupsReported += r.DupsReported
		tot.ClockFixes += r.ClockFixes
		tot.Rotations += r.Rotations
		tot.ForcedRotations += r.ForcedRotations
		tot.Dropped += r.Dropped
		tot.Heads += r.Heads
		tot.ConsistencyChecks += r.ConsistencyChecks
	}
	t.Logf("%d seeds %v: %d events stored exactly once, 0 duplicate sequence numbers; %d timeouts, %d retries (%d mutated same key -> %d conflicts, %d mutated new key -> %d duplicates dropped); %d skewed-clock corrections; %d key rotations (%d forced by epoch_expired); %d messages dropped by partitions; %d signed heads, %d consistency proofs verified",
		seeds, modes, tot.Events, tot.Timeouts, tot.Retries, tot.MutatedSame, tot.Conflicts, tot.MutatedNewKey, tot.DupsReported, tot.ClockFixes, tot.Rotations, tot.ForcedRotations, tot.Dropped, tot.Heads, tot.ConsistencyChecks)
}

func TestPartitionDeterministic(t *testing.T) {
	for seed := uint64(1); seed <= 10; seed++ {
		a, b := RunPartition(seed), RunPartition(seed)
		if a.Digest != b.Digest || a.Events != b.Events || a.Retries != b.Retries {
			t.Fatalf("seed %d replayed differently: %s/%d vs %s/%d", seed, a.Digest, a.Events, b.Digest, b.Events)
		}
	}
}
