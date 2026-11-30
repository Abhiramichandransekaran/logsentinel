package pagestore

import (
	"errors"
	"math/rand/v2"
	"testing"
)

func sbFor(commit uint64) Superblock {
	sb := Superblock{Commit: commit, Epoch: uint32(commit + 100), Leaves: commit * 10,
		NodePages: commit, NodeRecords: commit * 19, RefPages: commit * 2, RefRecords: commit * 10}
	sb.Root[0], sb.Root[31] = byte(commit), 0xEE
	return sb
}

func TestSuperblockNew(t *testing.T) {
	sb, ok, err := ReadSuperblock(NewMemFS())
	if err != nil || ok || sb != (Superblock{}) {
		t.Fatalf("empty FS: %+v, %v, %v; want zero, false, nil", sb, ok, err)
	}
}

func TestSuperblockRoundTripAlternates(t *testing.T) {
	fs := NewMemFS()
	for c := uint64(1); c <= 5; c++ {
		if err := WriteSuperblock(fs, sbFor(c)); err != nil {
			t.Fatal(err)
		}
		got, ok, err := ReadSuperblock(fs)
		if err != nil || !ok || got != sbFor(c) {
			t.Fatalf("after commit %d: %+v, %v, %v", c, got, ok, err)
		}
	}
	// Both slots hold valid, different commits: 4 in slot 0, 5 in slot 1.
	f, _ := fs.Open(superblockFile)
	slot := make([]byte, PageSize)
	for i, want := range []uint64{4, 5} {
		f.ReadAt(slot, int64(i*PageSize))
		sb, err := decodeSuperblock(slot)
		if err != nil || sb.Commit != want {
			t.Fatalf("slot %d: commit %d, %v; want %d", i, sb.Commit, err, want)
		}
	}
}

func TestSuperblockTornNewestSlot(t *testing.T) {
	seen := map[uint64]int{}
	for seed := uint64(1); seed <= 100; seed++ {
		fs := NewMemFS()
		for c := uint64(1); c <= 7; c++ {
			WriteSuperblock(fs, sbFor(c))
		}
		fs.CrashAfter(1) // the slot write lands in the cache, the sync fails
		if err := WriteSuperblock(fs, sbFor(8)); !errors.Is(err, ErrCrashed) {
			t.Fatalf("err = %v, want ErrCrashed", err)
		}
		fs.Crash(rand.New(rand.NewPCG(seed, 5)))
		got, ok, err := ReadSuperblock(fs)
		if err != nil || !ok || (got != sbFor(7) && got != sbFor(8)) {
			t.Fatalf("seed %d: %+v, %v, %v; want commit 7 or a complete 8", seed, got, ok, err)
		}
		seen[got.Commit]++
	}
	if seen[7] == 0 || seen[8] == 0 {
		t.Fatalf("both outcomes expected over 100 seeds, got %v", seen)
	}
	t.Logf("after a torn superblock write: %v", seen)
}

func TestSuperblockBothSlotsCorrupt(t *testing.T) {
	fs := NewMemFS()
	WriteSuperblock(fs, sbFor(1))
	WriteSuperblock(fs, sbFor(2))
	fs.FlipBit(superblockFile, 10, 0)
	fs.FlipBit(superblockFile, PageSize+10, 0)
	if _, _, err := ReadSuperblock(fs); !errors.Is(err, ErrSuperblockCorrupt) {
		t.Fatalf("err = %v, want ErrSuperblockCorrupt", err)
	}
}

// TestSuperblockTornFirstCommit: power is cut during the very first commit of
// a new store. Reading afterwards must give "new store" or the complete first
// commit, never a corruption error.
func TestSuperblockTornFirstCommit(t *testing.T) {
	seen := map[string]int{}
	for seed := uint64(1); seed <= 200; seed++ {
		for crashAt := 0; crashAt <= 4; crashAt++ {
			fs := NewMemFS()
			fs.CrashAfter(crashAt)
			WriteSuperblock(fs, sbFor(1))
			fs.Crash(rand.New(rand.NewPCG(seed, uint64(crashAt))))
			got, ok, err := ReadSuperblock(fs)
			switch {
			case err != nil:
				t.Fatalf("seed %d crash after %d ops: %v", seed, crashAt, err)
			case !ok:
				seen["new store"]++
			case got == sbFor(1):
				seen["commit 1"]++
			default:
				t.Fatalf("seed %d: read %+v", seed, got)
			}
		}
	}
	t.Logf("after a power cut during the first commit: %v", seen)
}
