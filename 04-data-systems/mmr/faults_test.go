package mmr

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"mmr/pagestore"
)

// batch makes n leaves continuing from index `from`.
func batch(rng *rand.Rand, from uint64, n int) ([]Hash, [][]byte) {
	leaves := make([]Hash, n)
	refs := make([][]byte, n)
	for i := range leaves {
		idx := from + uint64(i)
		leaves[i] = LeafHash(idx, []byte(fmt.Sprintf("event %d %d", idx, rng.Uint64())))
		refs[i] = refFor(idx)
	}
	return leaves, refs
}

func feed(mem *MemTree, leaves []Hash) {
	for _, l := range leaves {
		mem.AppendLeaf(l)
	}
}

// TestCrashRecoveryAcrossSeeds: power is cut at a random point of a commit
// (unsynced writes kept, lost or torn by 512-byte sector), then the tree is
// reopened. Nothing acknowledged may be lost, the unacknowledged batch is
// either fully there or fully gone, and roots and proofs stay exact.
func TestCrashRecoveryAcrossSeeds(t *testing.T) {
	if testing.Short() {
		t.Skip("1,000-seed run skipped with -short")
	}
	survived, discarded, tornPages := 0, 0, 0
	for seed := uint64(1); seed <= 1000; seed++ {
		rng := rand.New(rand.NewPCG(seed, 30))
		fs := pagestore.NewMemFS()
		dt, _, err := OpenDiskTree(fs, smallDisk)
		if err != nil {
			t.Fatal(err)
		}
		mem := NewMemTree()
		for k := 1 + rng.IntN(6); k > 0; k-- {
			l, r := batch(rng, mem.Leaves(), 1+rng.IntN(300))
			if err := dt.Append(l, r); err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
			feed(mem, l)
		}
		fs.CrashAfter(rng.IntN(20))
		var inflight []Hash
		for k := 0; k < 20; k++ {
			l, r := batch(rng, mem.Leaves(), 1+rng.IntN(300))
			if err := dt.Append(l, r); err != nil {
				if !errors.Is(err, pagestore.ErrCrashed) {
					t.Fatalf("seed %d: unexpected error %v", seed, err)
				}
				inflight = l
				break
			}
			feed(mem, l) // acknowledged
		}
		fs.Crash(rng)

		dt2, rep, err := OpenDiskTree(fs, smallDisk)
		if err != nil {
			t.Fatalf("seed %d: reopen after crash: %v", seed, err)
		}
		tornPages += rep.Nodes.TornDiscarded + rep.Refs.TornDiscarded
		switch got := dt2.Leaves(); {
		case got == mem.Leaves():
			discarded++
		case inflight != nil && got == mem.Leaves()+uint64(len(inflight)):
			survived++ // its superblock made it to disk before the power cut
			feed(mem, inflight)
		default:
			t.Fatalf("seed %d: %d leaves after recovery, acknowledged %d (in flight %d)", seed, got, mem.Leaves(), len(inflight))
		}
		sameTree(t, dt2, mem, rng)
		l, r := batch(rng, mem.Leaves(), 1+rng.IntN(300)) // and it keeps working
		if err := dt2.Append(l, r); err != nil {
			t.Fatalf("seed %d: append after recovery: %v", seed, err)
		}
		feed(mem, l)
		sameTree(t, dt2, mem, rng)
		dt2.Close()
	}
	t.Logf("1000 crashes: in-flight batch discarded %d times, survived (superblock durable) %d times; %d torn pages thrown away; 0 acknowledged leaves lost",
		discarded, survived, tornPages)
}

// damageStripes flips one random bit in at most one page (data or parity)
// of every stripe, with probability 1/2 per stripe. It returns how many
// pages it damaged.
func damageStripes(fs *pagestore.MemFS, rng *rand.Rand, segPages int) int {
	damaged := 0
	files := fs.Files()
	sizes := map[string]int64{}
	for _, name := range files {
		f, _ := fs.Open(name)
		sizes[name], _ = f.Size()
	}
	for _, name := range files {
		if !strings.HasSuffix(name, ".seg") {
			continue
		}
		par := strings.TrimSuffix(name, ".seg") + ".par"
		pages := sizes[name] / pagestore.PageSize
		for s := int64(0); s*16 < pages; s++ {
			if rng.IntN(2) == 0 {
				continue
			}
			first, n := s*16, min(16, pages-s*16)
			var target string
			var off int64
			if k := rng.Int64N(n + 1); k == n {
				target, off = par, s*pagestore.PageSize // the stripe's parity page
			} else {
				target, off = name, (first+k)*pagestore.PageSize
			}
			fs.FlipBit(target, off+rng.Int64N(pagestore.PageSize), uint(rng.IntN(8)))
			damaged++
		}
	}
	return damaged
}

// TestBitRotRepairAcrossSeeds: random bits rot in committed pages and parity
// (at most one damaged page per 16-page stripe). Odd seeds repair while
// reading (the tree is open, reads go to disk); even seeds repair when the
// tree is reopened (scrub). Every node and reference must read back exactly,
// and each repair must take under 50 ms.
func TestBitRotRepairAcrossSeeds(t *testing.T) {
	if testing.Short() {
		t.Skip("1,000-seed run skipped with -short")
	}
	opts := DiskOptions{Pages: pagestore.Options{SegmentPages: 32, CachePages: 2}}
	var slowest time.Duration
	damagedTotal, readRepairs, scrubRepairs, parityRewrites := 0, int64(0), 0, 0
	for seed := uint64(1); seed <= 1000; seed++ {
		rng := rand.New(rand.NewPCG(seed, 31))
		fs := pagestore.NewMemFS()
		dt, _, err := OpenDiskTree(fs, opts)
		if err != nil {
			t.Fatal(err)
		}
		mem := NewMemTree()
		for mem.Leaves() < 2000 {
			l, r := batch(rng, mem.Leaves(), 1+rng.IntN(400))
			if err := dt.Append(l, r); err != nil {
				t.Fatal(err)
			}
			feed(mem, l)
		}
		if seed%2 == 0 {
			dt.Close()
			damagedTotal += damageStripes(fs, rng, 32)
			var rep RecoveryReport
			if dt, rep, err = OpenDiskTree(fs, opts); err != nil {
				t.Fatalf("seed %d: reopen with bit rot: %v", seed, err)
			}
			scrubRepairs += rep.Nodes.Repaired + rep.Refs.Repaired
			parityRewrites += rep.Nodes.ParityRewritten + rep.Refs.ParityRewritten
		} else {
			damagedTotal += damageStripes(fs, rng, 32)
		}
		for pos := uint64(0); pos < NodeCount(mem.Leaves()); pos++ {
			start := time.Now()
			got, err := dt.Node(pos)
			slowest = max(slowest, time.Since(start))
			want, _ := mem.Node(pos)
			if err != nil || got != want {
				t.Fatalf("seed %d: node %d: %v (unrepairable: %v)", seed, pos, err, errors.Is(err, pagestore.ErrUnrepairable))
			}
		}
		for i := uint64(0); i < mem.Leaves(); i++ {
			start := time.Now()
			ref, err := dt.LeafRef(i)
			slowest = max(slowest, time.Since(start))
			if err != nil || string(ref) != string(refFor(i)) {
				t.Fatalf("seed %d: ref %d: %q, %v", seed, i, ref, err)
			}
		}
		if got, _ := Root(dt, mem.Leaves()); got != dt.Root() {
			t.Fatalf("seed %d: root changed", seed)
		}
		readRepairs += dt.Repairs()
		dt.Close()
	}
	t.Logf("1000 seeds: %d pages damaged; repaired %d on read, %d at open (scrub), %d parity pages rewritten; slowest read incl. repair %v",
		damagedTotal, readRepairs, scrubRepairs, parityRewrites, slowest)
	if slowest > 50*time.Millisecond {
		t.Fatalf("slowest read with repair took %v, limit 50ms", slowest)
	}
}
