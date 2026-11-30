package algo

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

func TestBTreeEmpty(t *testing.T) {
	tr := NewBTree()
	if _, ok := tr.Min(); ok {
		t.Fatal("Min on empty tree reported ok")
	}
	if _, ok := tr.Max(); ok {
		t.Fatal("Max on empty tree reported ok")
	}
	if _, ok := tr.Kth(0); ok {
		t.Fatal("Kth(0) on empty tree reported ok")
	}
	if r := tr.Rank(5); r != 0 {
		t.Fatalf("Rank(5) = %d, want 0", r)
	}
	if tr.Delete(5) {
		t.Fatal("Delete(5) on empty tree returned true")
	}
}

// TestBTreeAgainstSortedSlice drives random inserts and deletes and compares
// every query with a sorted slice after each operation. Node size 4 forces
// deep trees and constant splits, borrows and merges; 64 is the real size.
func TestBTreeAgainstSortedSlice(t *testing.T) {
	for _, degree := range []int{4, 5, 64} {
		t.Run(fmt.Sprintf("node size %d", degree), func(t *testing.T) {
			for seed := uint64(1); seed <= 50; seed++ {
				rng := rand.New(rand.NewPCG(seed, 99))
				tr := newBTreeDegree(degree)
				var oracle []uint64
				present := map[uint64]bool{}
				for op := 0; op < 3000; op++ {
					// Grow for the first half, then shrink, so deletes empty the tree.
					insertBias := 6
					if op > 1500 {
						insertBias = 3
					}
					switch r := rng.IntN(10); {
					case r < insertBias || len(oracle) == 0:
						k := rng.Uint64N(1_000_000)
						for present[k] {
							k = rng.Uint64N(1_000_000)
						}
						present[k] = true
						tr.Insert(k)
						i, _ := slices.BinarySearch(oracle, k)
						oracle = slices.Insert(oracle, i, k)
					case r < 9:
						i := rng.IntN(len(oracle))
						if rng.IntN(3) == 0 {
							i = 0 // the window engine mostly deletes the minimum
						}
						k := oracle[i]
						if !tr.Delete(k) {
							t.Fatalf("seed %d op %d: Delete(%d) of present key returned false", seed, op, k)
						}
						delete(present, k)
						oracle = slices.Delete(oracle, i, i+1)
					default:
						k := 1_000_000 + rng.Uint64N(1000)
						if tr.Delete(k) {
							t.Fatalf("seed %d op %d: Delete(%d) of absent key returned true", seed, op, k)
						}
					}
					checkTree(t, tr, oracle, rng, seed, op)
				}
				for len(oracle) > 0 { // drain completely
					k := oracle[0]
					if !tr.Delete(k) {
						t.Fatalf("seed %d drain: Delete(%d) returned false", seed, k)
					}
					oracle = oracle[1:]
					checkTree(t, tr, oracle, rng, seed, -1)
				}
			}
		})
	}
}

func checkTree(t *testing.T, tr *BTree, oracle []uint64, rng *rand.Rand, seed uint64, op int) {
	t.Helper()
	if tr.Len() != len(oracle) {
		t.Fatalf("seed %d op %d: Len = %d, want %d", seed, op, tr.Len(), len(oracle))
	}
	if len(oracle) == 0 {
		if _, ok := tr.Min(); ok {
			t.Fatalf("seed %d op %d: Min on emptied tree reported ok", seed, op)
		}
		return
	}
	if m, ok := tr.Min(); !ok || m != oracle[0] {
		t.Fatalf("seed %d op %d: Min = %d,%v want %d", seed, op, m, ok, oracle[0])
	}
	if m, ok := tr.Max(); !ok || m != oracle[len(oracle)-1] {
		t.Fatalf("seed %d op %d: Max = %d,%v want %d", seed, op, m, ok, oracle[len(oracle)-1])
	}
	if op%50 == 0 { // full sweep now and then, spot checks otherwise
		for i, want := range oracle {
			if got, ok := tr.Kth(i); !ok || got != want {
				t.Fatalf("seed %d op %d: Kth(%d) = %d,%v want %d", seed, op, i, got, ok, want)
			}
		}
	} else {
		i := rng.IntN(len(oracle))
		if got, ok := tr.Kth(i); !ok || got != oracle[i] {
			t.Fatalf("seed %d op %d: Kth(%d) = %d,%v want %d", seed, op, i, got, ok, oracle[i])
		}
	}
	if _, ok := tr.Kth(len(oracle)); ok {
		t.Fatalf("seed %d op %d: Kth(Len) reported ok", seed, op)
	}
	for _, x := range []uint64{oracle[rng.IntN(len(oracle))], rng.Uint64N(1_001_000), 0} {
		want, _ := slices.BinarySearch(oracle, x)
		if got := tr.Rank(x); got != want {
			t.Fatalf("seed %d op %d: Rank(%d) = %d, want %d", seed, op, x, got, want)
		}
	}
}
