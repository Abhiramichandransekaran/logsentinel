package mmr

import (
	"errors"
	"math/rand/v2"
	"testing"
)

// countingReader counts node reads, to check proofs stay O(log N).
type countingReader struct {
	NodeReader
	reads int
}

func (c *countingReader) Node(pos uint64) (Hash, error) {
	c.reads++
	return c.NodeReader.Node(pos)
}

func TestInclusionSingleLeaf(t *testing.T) {
	leaf := LeafHash(0, []byte("only event"))
	tr := buildTree([]Hash{leaf})
	root, _ := Root(tr, 1)
	if root != leaf {
		t.Fatalf("one-leaf root = %v, want the leaf hash %v", root, leaf)
	}
	proof, err := InclusionProof(tr, 0, 1)
	if err != nil || len(proof) != 0 {
		t.Fatalf("InclusionProof(0,1) = %v, %v; want empty", proof, err)
	}
	if err := VerifyInclusion(0, 1, leaf, proof, root); err != nil {
		t.Fatalf("VerifyInclusion: %v", err)
	}
}

func TestInclusionAllPairsSmall(t *testing.T) {
	leaves := randomLeaves(rand.New(rand.NewPCG(4, 4)), 128)
	tr := buildTree(leaves)
	for size := 1; size <= 128; size++ {
		root := refMTH(leaves[:size])
		for idx := 0; idx < size; idx++ {
			proof, err := InclusionProof(tr, uint64(idx), uint64(size))
			if err != nil {
				t.Fatalf("InclusionProof(%d,%d): %v", idx, size, err)
			}
			want := refPATH(idx, leaves[:size])
			if len(proof) != len(want) {
				t.Fatalf("(%d,%d): proof has %d elements, reference %d", idx, size, len(proof), len(want))
			}
			for i := range want {
				if proof[i] != want[i] {
					t.Fatalf("(%d,%d): element %d differs from RFC 9162 PATH", idx, size, i)
				}
			}
			if len(proof) > int(heightFor(uint64(size))) {
				t.Fatalf("(%d,%d): %d elements, more than height %d", idx, size, len(proof), heightFor(uint64(size)))
			}
			if err := VerifyInclusion(uint64(idx), uint64(size), leaves[idx], proof, root); err != nil {
				t.Fatalf("(%d,%d): VerifyInclusion: %v", idx, size, err)
			}
		}
	}
}

func TestInclusionRandomLarge(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 5))
	leaves := randomLeaves(rng, 5000)
	tr := buildTree(leaves)
	roots := map[uint64]Hash{}
	for i := 0; i < 2000; i++ {
		size := 1 + rng.Uint64N(5000)
		idx := rng.Uint64N(size)
		root, ok := roots[size]
		if !ok {
			root, _ = Root(tr, size)
			roots[size] = root
		}
		proof, err := InclusionProof(tr, idx, size)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyInclusion(idx, size, leaves[idx], proof, root); err != nil {
			t.Fatalf("(%d,%d): %v", idx, size, err)
		}
	}
}

func TestInclusionReadsAreLogarithmic(t *testing.T) {
	rng := rand.New(rand.NewPCG(6, 6))
	tr := buildTree(randomLeaves(rng, 100_000))
	for i := 0; i < 500; i++ {
		size := 1 + rng.Uint64N(100_000)
		idx := rng.Uint64N(size)
		cr := &countingReader{NodeReader: tr}
		if _, err := InclusionProof(cr, idx, size); err != nil {
			t.Fatal(err)
		}
		if limit := 2*int(heightFor(size)) + 2; cr.reads > limit {
			t.Fatalf("(%d,%d): %d node reads, limit %d", idx, size, cr.reads, limit)
		}
	}
}

func TestVerifyInclusionRejectsTampering(t *testing.T) {
	leaves := randomLeaves(rand.New(rand.NewPCG(7, 7)), 100)
	tr := buildTree(leaves)
	const idx, size = 37, 100
	root, _ := Root(tr, size)
	proof, _ := InclusionProof(tr, idx, size)
	if err := VerifyInclusion(idx, size, leaves[idx], proof, root); err != nil {
		t.Fatalf("untampered proof: %v", err)
	}
	mustFail := func(what string, index uint64, leaf Hash, p []Hash, r Hash) {
		t.Helper()
		if err := VerifyInclusion(index, size, leaf, p, r); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("%s: err = %v, want ErrInvalidProof", what, err)
		}
	}
	for i := range proof {
		for bit := 0; bit < 256; bit++ {
			p := append([]Hash(nil), proof...)
			p[i][bit/8] ^= 1 << (bit % 8)
			mustFail("flipped bit", idx, leaves[idx], p, root)
		}
	}
	mustFail("another leaf", idx, leaves[idx+1], proof, root)
	mustFail("index-1", idx-1, leaves[idx], proof, root)
	mustFail("index+1", idx+1, leaves[idx], proof, root)
	otherRoot, _ := Root(tr, size-1)
	mustFail("another root", idx, leaves[idx], proof, otherRoot)
	mustFail("dropped element", idx, leaves[idx], proof[:len(proof)-1], root)
	mustFail("extra element", idx, leaves[idx], append(append([]Hash(nil), proof...), proof[0]), root)
	mustFail("index beyond size", size, leaves[idx], proof, root)
	if err := VerifyInclusion(0, 0, leaves[0], nil, EmptyRoot()); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("size 0: err = %v, want ErrInvalidProof", err)
	}
}

func TestInclusionRangeErrors(t *testing.T) {
	tr := buildTree(randomLeaves(rand.New(rand.NewPCG(8, 8)), 10))
	for _, c := range []struct{ idx, size uint64 }{{10, 10}, {3, 11}, {0, 0}} {
		if _, err := InclusionProof(tr, c.idx, c.size); !errors.Is(err, ErrRange) {
			t.Fatalf("InclusionProof(%d,%d): err = %v, want ErrRange", c.idx, c.size, err)
		}
	}
}
