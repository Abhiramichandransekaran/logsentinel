package mmr

import (
	"errors"
	"math/rand/v2"
	"testing"
)

func TestConsistencyEdgeSizes(t *testing.T) {
	leaves := randomLeaves(rand.New(rand.NewPCG(9, 9)), 64)
	tr := buildTree(leaves)
	for n := uint64(1); n <= 64; n++ {
		rootN, _ := Root(tr, n)
		same, err := ConsistencyProof(tr, n, n)
		if err != nil || len(same) != 0 {
			t.Fatalf("ConsistencyProof(%d,%d) = %v, %v; want empty", n, n, same, err)
		}
		if err := VerifyConsistency(n, n, rootN, rootN, same); err != nil {
			t.Fatalf("m == n == %d: %v", n, err)
		}
		if n > 1 {
			other, _ := Root(tr, n-1)
			if err := VerifyConsistency(n, n, other, rootN, same); !errors.Is(err, ErrInvalidProof) {
				t.Fatalf("m == n == %d with different roots: err = %v, want ErrInvalidProof", n, err)
			}
		}
		root1, _ := Root(tr, 1)
		p, err := ConsistencyProof(tr, 1, n)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyConsistency(1, n, root1, rootN, p); err != nil {
			t.Fatalf("m = 1, n = %d: %v", n, err)
		}
	}
}

func TestConsistencyAllPairsSmall(t *testing.T) {
	leaves := randomLeaves(rand.New(rand.NewPCG(10, 10)), 96)
	tr := buildTree(leaves)
	for n := 1; n <= 96; n++ {
		rootN := refMTH(leaves[:n])
		for m := 1; m <= n; m++ {
			proof, err := ConsistencyProof(tr, uint64(m), uint64(n))
			if err != nil {
				t.Fatalf("ConsistencyProof(%d,%d): %v", m, n, err)
			}
			want := refPROOF(m, leaves[:n])
			if len(proof) != len(want) {
				t.Fatalf("(%d,%d): %d elements, reference %d", m, n, len(proof), len(want))
			}
			for i := range want {
				if proof[i] != want[i] {
					t.Fatalf("(%d,%d): element %d differs from RFC 9162 PROOF", m, n, i)
				}
			}
			if len(proof) > int(heightFor(uint64(n)))+1 {
				t.Fatalf("(%d,%d): %d elements, more than height+1", m, n, len(proof))
			}
			if err := VerifyConsistency(uint64(m), uint64(n), refMTH(leaves[:m]), rootN, proof); err != nil {
				t.Fatalf("(%d,%d): VerifyConsistency: %v", m, n, err)
			}
		}
	}
}

func TestConsistencyRandomLarge(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 11))
	tr := buildTree(randomLeaves(rng, 5000))
	for i := 0; i < 2000; i++ {
		n := 1 + rng.Uint64N(5000)
		m := 1 + rng.Uint64N(n)
		rootM, _ := Root(tr, m)
		rootN, _ := Root(tr, n)
		cr := &countingReader{NodeReader: tr}
		proof, err := ConsistencyProof(cr, m, n)
		if err != nil {
			t.Fatal(err)
		}
		if limit := 2*int(heightFor(n)) + 2; cr.reads > limit {
			t.Fatalf("(%d,%d): %d node reads, limit %d", m, n, cr.reads, limit)
		}
		if err := VerifyConsistency(m, n, rootM, rootN, proof); err != nil {
			t.Fatalf("(%d,%d): %v", m, n, err)
		}
	}
}

// TestConsistencyDetectsSplitView: a log server shows auditor B a history
// that differs from what auditor A later sees (leaf 40 was swapped). B's
// saved head cannot be proven to be a prefix of A's tree.
func TestConsistencyDetectsSplitView(t *testing.T) {
	rng := rand.New(rand.NewPCG(12, 12))
	a := randomLeaves(rng, 80)
	b := append([]Hash(nil), a[:50]...)
	b[40] = LeafHash(40, []byte("forged event"))
	treeA, treeB := buildTree(a), buildTree(b)

	rootB50, _ := Root(treeB, 50)
	rootA50, _ := Root(treeA, 50)
	rootA80, _ := Root(treeA, 80)
	proof, err := ConsistencyProof(treeA, 50, 80)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistency(50, 80, rootB50, rootA80, proof); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("split view not detected: err = %v", err)
	}
	if err := VerifyConsistency(50, 80, rootA50, rootA80, proof); err != nil {
		t.Fatalf("honest history rejected: %v", err)
	}
}

func TestVerifyConsistencyRejectsTampering(t *testing.T) {
	tr := buildTree(randomLeaves(rand.New(rand.NewPCG(13, 13)), 100))
	const m, n = 37, 100
	rootM, _ := Root(tr, m)
	rootN, _ := Root(tr, n)
	proof, _ := ConsistencyProof(tr, m, n)
	if err := VerifyConsistency(m, n, rootM, rootN, proof); err != nil {
		t.Fatalf("untampered proof: %v", err)
	}
	mustFail := func(what string, mm uint64, rm, rn Hash, p []Hash) {
		t.Helper()
		if err := VerifyConsistency(mm, n, rm, rn, p); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s: err = %v, want ErrInvalidProof", what, err)
		}
	}
	for i := range proof {
		for bit := 0; bit < 256; bit++ {
			p := append([]Hash(nil), proof...)
			p[i][bit/8] ^= 1 << (bit % 8)
			mustFail("flipped bit", m, rootM, rootN, p)
		}
	}
	mustFail("swapped roots", m, rootN, rootM, proof)
	mustFail("m-1", m-1, rootM, rootN, proof)
	mustFail("m+1", m+1, rootM, rootN, proof)
	mustFail("dropped element", m, rootM, rootN, proof[:len(proof)-1])
	mustFail("extra element", m, rootM, rootN, append(append([]Hash(nil), proof...), proof[0]))
	mustFail("m = 0", 0, rootM, rootN, proof)
	if err := VerifyConsistency(n+1, n, rootM, rootN, proof); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("m > n: err = %v, want ErrInvalidProof", err)
	}
}

func TestConsistencyRangeErrors(t *testing.T) {
	tr := buildTree(randomLeaves(rand.New(rand.NewPCG(14, 14)), 10))
	for _, c := range []struct{ m, n uint64 }{{0, 5}, {6, 5}, {5, 11}} {
		if _, err := ConsistencyProof(tr, c.m, c.n); !errors.Is(err, ErrRange) {
			t.Fatalf("ConsistencyProof(%d,%d): err = %v, want ErrRange", c.m, c.n, err)
		}
	}
}
