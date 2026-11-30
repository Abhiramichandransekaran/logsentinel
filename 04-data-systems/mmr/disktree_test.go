package mmr

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"mmr/pagestore"
)

var smallDisk = DiskOptions{Pages: pagestore.Options{SegmentPages: 32}}

func refFor(i uint64) []byte { return []byte(fmt.Sprintf("demo-auth:%d", i+1)) }

func openDisk(t *testing.T, fs pagestore.FS) (*DiskTree, RecoveryReport) {
	t.Helper()
	dt, rep, err := OpenDiskTree(fs, smallDisk)
	if err != nil {
		t.Fatal(err)
	}
	return dt, rep
}

// appendBatch appends n leaves (with refs) to both trees.
func appendBatch(t *testing.T, dt *DiskTree, mem *MemTree, rng *rand.Rand, n int) {
	t.Helper()
	leaves := make([]Hash, n)
	refs := make([][]byte, n)
	for i := range leaves {
		idx := mem.Leaves()
		leaves[i] = LeafHash(idx, []byte(fmt.Sprintf("event %d %d", idx, rng.Uint64())))
		refs[i] = refFor(idx)
		mem.AppendLeaf(leaves[i])
	}
	if err := dt.Append(leaves, refs); err != nil {
		t.Fatal(err)
	}
}

// sameTree checks roots, random proofs and refs of a disk tree against a MemTree.
func sameTree(t *testing.T, dt *DiskTree, mem *MemTree, rng *rand.Rand) {
	t.Helper()
	n := mem.Leaves()
	if dt.Leaves() != n {
		t.Fatalf("Leaves = %d, want %d", dt.Leaves(), n)
	}
	want, _ := Root(mem, n)
	if got := dt.Root(); got != want {
		t.Fatalf("Root = %v, want %v", got, want)
	}
	if got, err := Root(dt, n); err != nil || got != want {
		t.Fatalf("Root(disk) = %v, %v; want %v", got, err, want)
	}
	if n == 0 {
		return
	}
	for k := 0; k < 20; k++ {
		size := 1 + rng.Uint64N(n)
		idx := rng.Uint64N(size)
		a, err := InclusionProof(dt, idx, size)
		b, _ := InclusionProof(mem, idx, size)
		if err != nil || len(a) != len(b) {
			t.Fatalf("inclusion (%d,%d): %v", idx, size, err)
		}
		for i := range a {
			if a[i] != b[i] {
				t.Fatalf("inclusion (%d,%d) element %d differs", idx, size, i)
			}
		}
		m := 1 + rng.Uint64N(size)
		c, err := ConsistencyProof(dt, m, size)
		d, _ := ConsistencyProof(mem, m, size)
		if err != nil || len(c) != len(d) {
			t.Fatalf("consistency (%d,%d): %v", m, size, err)
		}
		for i := range c {
			if c[i] != d[i] {
				t.Fatalf("consistency (%d,%d) element %d differs", m, size, i)
			}
		}
		ref, err := dt.LeafRef(idx)
		if err != nil || !bytes.Equal(ref, refFor(idx)) {
			t.Fatalf("LeafRef(%d) = %q, %v", idx, ref, err)
		}
	}
}

func TestDiskTreeMatchesMemTree(t *testing.T) {
	rng := rand.New(rand.NewPCG(20, 20))
	dt, _ := openDisk(t, pagestore.NewMemFS())
	mem := NewMemTree()
	sameTree(t, dt, mem, rng) // empty
	for mem.Leaves() < 3000 {
		appendBatch(t, dt, mem, rng, 1+rng.IntN(200))
		sameTree(t, dt, mem, rng)
	}
}

func TestDiskTreeReopen(t *testing.T) {
	rng := rand.New(rand.NewPCG(21, 21))
	fs := pagestore.NewMemFS()
	dt, rep1 := openDisk(t, fs)
	mem := NewMemTree()
	for i := 0; i < 15; i++ {
		appendBatch(t, dt, mem, rng, 1+rng.IntN(200))
	}
	dt.Close()
	dt2, rep2 := openDisk(t, fs)
	if rep2.Epoch != rep1.Epoch+1 {
		t.Fatalf("epoch %d after reopen, want %d", rep2.Epoch, rep1.Epoch+1)
	}
	sameTree(t, dt2, mem, rng)
	appendBatch(t, dt2, mem, rng, 77) // keeps growing after a reopen
	sameTree(t, dt2, mem, rng)
}

func TestDiskTreeOSFS(t *testing.T) {
	rng := rand.New(rand.NewPCG(22, 22))
	dir := t.TempDir()
	fs, err := pagestore.NewOSFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	dt, _ := openDisk(t, fs)
	mem := NewMemTree()
	for mem.Leaves() < 2000 {
		appendBatch(t, dt, mem, rng, 1+rng.IntN(300))
	}
	t.Logf("direct I/O active: %v", fs.DirectIO())
	dt.Close()
	fs2, _ := pagestore.NewOSFS(dir)
	dt2, _ := openDisk(t, fs2)
	defer dt2.Close()
	sameTree(t, dt2, mem, rng)
}

// forgeNode rewrites node pos with another hash and a *valid* CRC, as an
// attacker with disk access would (CRCs stop rot, not forgery).
func forgeNode(t *testing.T, fs pagestore.FS, pos uint64) {
	t.Helper()
	// Walk the node pages of segment files until the page holding pos.
	for s := 0; ; s++ {
		name := fmt.Sprintf("nodes-%06d.seg", s)
		f, err := fs.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		size, _ := f.Size()
		for off := int64(0); off < size; off += pagestore.PageSize {
			page := pagestore.AlignedBuffer(pagestore.PageSize)
			f.ReadAt(page, off)
			h, payload, err := pagestore.DecodePage(page)
			if err != nil || pos < h.Start || pos >= h.Start+uint64(h.Count) {
				continue
			}
			rec := append([]byte(nil), payload[:int(h.Count)*32]...)
			rec[(pos-h.Start)*32] ^= 0xFF
			pagestore.EncodePage(page, h, rec)
			f.WriteAt(page, off)
			f.Sync()
			return
		}
		if size == 0 {
			t.Fatalf("node %d not found", pos)
		}
	}
}

func TestDiskTreeRootMismatchOnForgery(t *testing.T) {
	for _, c := range []struct {
		name string
		pos  func(n uint64) uint64
	}{
		{"leaf deep inside a peak", func(uint64) uint64 { return LeafPos(5) }},
		{"inner node", func(uint64) uint64 { return LeafPos(7) + 2 }}, // height-2 node over leaves 4..7
		{"the last leaf (a peak on its own)", func(n uint64) uint64 { return LeafPos(n - 1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(23, 23))
			fs := pagestore.NewMemFS()
			dt, _ := openDisk(t, fs)
			mem := NewMemTree()
			appendBatch(t, dt, mem, rng, 1001) // odd: the last leaf is a lone peak
			dt.Close()
			forgeNode(t, fs, c.pos(1001))
			_, _, err := OpenDiskTree(fs, smallDisk)
			if !errors.Is(err, ErrRootMismatch) {
				t.Fatalf("err = %v, want ErrRootMismatch", err)
			}
		})
	}
}

func TestDiskTreeRefTooLong(t *testing.T) {
	dt, _ := openDisk(t, pagestore.NewMemFS())
	leaves := []Hash{LeafHash(0, nil), LeafHash(1, nil)}
	err := dt.Append(leaves, [][]byte{[]byte("ok"), []byte(strings.Repeat("x", 80))})
	if !errors.Is(err, ErrRefTooLong) {
		t.Fatalf("err = %v, want ErrRefTooLong", err)
	}
	if dt.Leaves() != 0 {
		t.Fatalf("Leaves = %d after a rejected append, want 0", dt.Leaves())
	}
}

// TestHeadIsConsistentUnderAppends: readers running while the writer commits
// must never see a size from one commit and a root from another.
func TestHeadIsConsistentUnderAppends(t *testing.T) {
	rng := rand.New(rand.NewPCG(24, 24))
	dt, _ := openDisk(t, pagestore.NewMemFS())
	mem := NewMemTree()
	stop := make(chan struct{})
	errs := make(chan error, 4)
	for g := 0; g < 4; g++ {
		go func() {
			for {
				select {
				case <-stop:
					errs <- nil
					return
				default:
				}
				h := dt.Head()
				r, err := Root(dt, h.Size)
				if err != nil || r != h.Root {
					errs <- fmt.Errorf("head size %d: Root = %v, %v; head root %v", h.Size, r, err, h.Root)
					return
				}
			}
		}()
	}
	for i := 0; i < 200; i++ {
		appendBatch(t, dt, mem, rng, 1+rng.IntN(50))
	}
	close(stop)
	for g := 0; g < 4; g++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}
