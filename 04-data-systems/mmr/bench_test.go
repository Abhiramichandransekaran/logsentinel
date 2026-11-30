package mmr

import (
	"math/rand/v2"
	"testing"
	"time"
)

func TestMillionLeaves(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test skipped with -short")
	}
	const n = 1_000_000
	rng := rand.New(rand.NewPCG(15, 15))
	payload := make([]byte, 200)
	tr := NewMemTree()
	leaves := make([]Hash, n)
	start := time.Now()
	for i := range leaves {
		payload[i%200] = byte(rng.Uint32()) // vary the payload a little
		leaves[i] = LeafHash(uint64(i), payload)
		tr.AppendLeaf(leaves[i])
	}
	appendTime := time.Since(start)

	const proofs = 10_000
	start = time.Now()
	maxIncl := 0
	for i := 0; i < proofs; i++ {
		size := 1 + rng.Uint64N(n)
		idx := rng.Uint64N(size)
		p, err := InclusionProof(tr, idx, size)
		if err != nil {
			t.Fatal(err)
		}
		root, _ := Root(tr, size)
		if err := VerifyInclusion(idx, size, leaves[idx], p, root); err != nil {
			t.Fatalf("inclusion (%d,%d): %v", idx, size, err)
		}
		maxIncl = max(maxIncl, len(p))
	}
	inclTime := time.Since(start)

	start = time.Now()
	maxCons := 0
	for i := 0; i < proofs; i++ {
		nn := 1 + rng.Uint64N(n)
		m := 1 + rng.Uint64N(nn)
		p, err := ConsistencyProof(tr, m, nn)
		if err != nil {
			t.Fatal(err)
		}
		rm, _ := Root(tr, m)
		rn, _ := Root(tr, nn)
		if err := VerifyConsistency(m, nn, rm, rn, p); err != nil {
			t.Fatalf("consistency (%d,%d): %v", m, nn, err)
		}
		maxCons = max(maxCons, len(p))
	}
	consTime := time.Since(start)

	t.Logf("append %d leaves (200-byte events): %v (%.0f ns/leaf)", n, appendTime.Round(time.Millisecond), float64(appendTime.Nanoseconds())/n)
	t.Logf("%d inclusion proofs built+verified: %v (%.1f us each), longest %d hashes", proofs, inclTime.Round(time.Millisecond), float64(inclTime.Microseconds())/proofs, maxIncl)
	t.Logf("%d consistency proofs built+verified: %v (%.1f us each), longest %d hashes", proofs, consTime.Round(time.Millisecond), float64(consTime.Microseconds())/proofs, maxCons)
	if maxIncl > 20 {
		t.Fatalf("longest inclusion proof %d hashes, want <= 20 for 1e6 leaves", maxIncl)
	}
}

func BenchmarkLeafHash200B(b *testing.B) {
	payload := make([]byte, 200)
	b.SetBytes(200)
	for i := 0; i < b.N; i++ {
		LeafHash(uint64(i), payload)
	}
}

func BenchmarkInclusionProof1M(b *testing.B) {
	tr := buildTree(randomLeaves(rand.New(rand.NewPCG(16, 16)), 1_000_000))
	rng := rand.New(rand.NewPCG(17, 17))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		size := 1 + rng.Uint64N(1_000_000)
		if _, err := InclusionProof(tr, rng.Uint64N(size), size); err != nil {
			b.Fatal(err)
		}
	}
}
