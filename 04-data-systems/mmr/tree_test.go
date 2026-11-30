package mmr

import (
	"errors"
	"math/rand/v2"
	"testing"

	"mmr/blake3"
)

func TestHashRules(t *testing.T) {
	d := []byte("event bytes")
	want := blake3.Sum256(append([]byte{0x00, 0, 0, 0, 0, 0, 0, 0, 5}, d...))
	if got := LeafHash(5, d); got != Hash(want) {
		t.Fatalf("LeafHash = %v, want %x", got, want)
	}
	l, r := LeafHash(0, []byte("l")), LeafHash(1, []byte("r"))
	in := append([]byte{0x01, 0x03}, l[:]...)
	in = append(in, r[:]...)
	if got := NodeHash(3, l, r); got != Hash(blake3.Sum256(in)) {
		t.Fatalf("NodeHash = %v, want %x", got, blake3.Sum256(in))
	}
	// Domain separation: the same 64 bytes as a leaf payload and as a node's
	// children must not hash alike.
	if LeafHash(0, append(l[:], r[:]...)) == NodeHash(0, l, r) {
		t.Fatal("leaf and node hashes collide: domain separation missing")
	}
	if EmptyRoot() != Hash(blake3.Sum256(nil)) {
		t.Fatal("EmptyRoot is not BLAKE3 of the empty string")
	}
}

func TestHeightFor(t *testing.T) {
	for _, c := range []struct {
		size uint64
		want uint8
	}{{1, 0}, {2, 1}, {3, 2}, {4, 2}, {5, 3}, {8, 3}, {9, 4}, {1 << 40, 40}, {1<<40 + 1, 41}} {
		if got := heightFor(c.size); got != c.want {
			t.Errorf("heightFor(%d) = %d, want %d", c.size, got, c.want)
		}
	}
}

func TestLeafPosAndNodeCount(t *testing.T) {
	for i, want := range []uint64{0, 1, 3, 4, 7, 8, 10, 11, 15} {
		if got := LeafPos(uint64(i)); got != want {
			t.Errorf("LeafPos(%d) = %d, want %d", i, got, want)
		}
	}
	for n, want := range []uint64{0, 1, 3, 4, 7, 8, 10, 11, 15} {
		if got := NodeCount(uint64(n)); got != want {
			t.Errorf("NodeCount(%d) = %d, want %d", n, got, want)
		}
	}
	tr := NewMemTree()
	rng := rand.New(rand.NewPCG(1, 1))
	for n, l := range randomLeaves(rng, 1000) {
		if idx := tr.AppendLeaf(l); idx != uint64(n) {
			t.Fatalf("AppendLeaf returned index %d, want %d", idx, n)
		}
		if got, want := uint64(len(tr.nodes)), NodeCount(uint64(n+1)); got != want {
			t.Fatalf("after %d leaves: %d nodes stored, want %d", n+1, got, want)
		}
		if got, _ := tr.Node(LeafPos(uint64(n))); got != l {
			t.Fatalf("leaf %d is not stored at LeafPos", n)
		}
	}
}

func TestRootMatchesReference(t *testing.T) {
	for seed := uint64(1); seed <= 30; seed++ {
		leaves := randomLeaves(rand.New(rand.NewPCG(seed, 2)), 300)
		tr := NewMemTree()
		for i, l := range leaves {
			tr.AppendLeaf(l)
			size := uint64(i + 1)
			got, err := Root(tr, size)
			if err != nil || got != refMTH(leaves[:size]) {
				t.Fatalf("seed %d size %d: Root = %v, %v; want %v", seed, size, got, err, refMTH(leaves[:size]))
			}
			if size == 50 || size == 150 || size == 300 {
				for s := uint64(0); s <= size; s++ { // every historical size still has its old root
					if got, err := Root(tr, s); err != nil || got != refMTH(leaves[:s]) {
						t.Fatalf("seed %d at %d: historical Root(%d) = %v, %v; want %v", seed, size, s, got, err, refMTH(leaves[:s]))
					}
				}
			}
		}
	}
}

func TestRootRange(t *testing.T) {
	tr := buildTree(randomLeaves(rand.New(rand.NewPCG(3, 3)), 10))
	if got, err := Root(tr, 0); err != nil || got != EmptyRoot() {
		t.Fatalf("Root(0) = %v, %v; want EmptyRoot", got, err)
	}
	if _, err := Root(tr, 11); !errors.Is(err, ErrRange) {
		t.Fatalf("Root(11) of a 10-leaf tree: err = %v, want ErrRange", err)
	}
}
