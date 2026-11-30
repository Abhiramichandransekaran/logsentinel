package dst

import "testing"

func TestEquivocationProvenInLogHashes(t *testing.T) {
	seeds := uint64(1000)
	if testing.Short() {
		seeds = 100
	}
	attacks, honest, maxHashes, maxRounds := 0, 0, 0, 0
	for seed := uint64(1); seed <= seeds; seed++ {
		r := RunEquivocation(seed)
		if r.Err != nil {
			t.Fatalf("seed %d (attack=%v fork %d, sizes %d/%d): %v", seed, r.Attack, r.Fork, r.NA, r.NB, r.Err)
		}
		if r.Attack {
			attacks++
		} else {
			honest++
		}
		maxHashes, maxRounds = max(maxHashes, r.Hashes), max(maxRounds, r.Rounds)
	}
	t.Logf("%d seeds: %d split views all proven (evidence verifies with the log's public key, exact fork leaf, at most %d hashes; at most %d gossip/bisection rounds); %d honest logs, 0 accused; tampered evidence always rejected",
		seeds, attacks, maxHashes, maxRounds, honest)
}

func TestEquivocationDeterministic(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		if a, b := RunEquivocation(seed), RunEquivocation(seed); a.Digest != b.Digest {
			t.Fatalf("seed %d replayed differently", seed)
		}
	}
}
