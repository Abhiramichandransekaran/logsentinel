package mmr

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"mmr/pagestore"
)

// BeforeCommit (Module II): each append's WAL record reaches the hook before
// its leaves are in the tree, and records arrive in leaf order.
func TestBeforeCommitSeesWALBeforeTreeInLeafOrder(t *testing.T) {
	var mu sync.Mutex
	var got []uint64 // first leaf of each record, in hook order
	var dt *DiskTree
	opts := AppenderOptions{RingSize: 64}
	opts.BeforeCommit = func(first uint64, n int, wal [][]byte) error {
		if dt.Leaves() != first {
			t.Errorf("hook at first=%d but tree already has %d leaves", first, dt.Leaves())
		}
		mu.Lock()
		defer mu.Unlock()
		for _, w := range wal {
			got = append(got, binary.BigEndian.Uint64(w))
		}
		return nil
	}
	dt, a := newAppender(t, pagestore.NewMemFS(), opts)
	var wg sync.WaitGroup
	for p := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				n := 1 + (p+i)%5
				ev := make([][]byte, n)
				for k := range ev {
					ev[k] = []byte{byte(p), byte(i), byte(k)}
				}
				if _, err := a.AppendWith(ev, nil, func(first uint64) []byte {
					return binary.BigEndian.AppendUint64(nil, first)
				}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if len(got) != 400 {
		t.Fatalf("%d WAL records, want 400", len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("WAL record %d (first=%d) after first=%d: not in leaf order", i, got[i], got[i-1])
		}
	}
}

func TestBeforeCommitFailureStopsTheTree(t *testing.T) {
	opts := AppenderOptions{RingSize: 16}
	opts.BeforeCommit = func(uint64, int, [][]byte) error { return errors.New("wal disk full") }
	dt, a := newAppender(t, pagestore.NewMemFS(), opts)
	_, err := a.AppendWith([][]byte{[]byte("x")}, nil, func(uint64) []byte { return []byte("rec") })
	if !errors.Is(err, ErrBroken) {
		t.Fatalf("got %v, want ErrBroken", err)
	}
	if dt.Leaves() != 0 {
		t.Fatalf("tree has %d leaves after a failed WAL write, want 0", dt.Leaves())
	}
}
