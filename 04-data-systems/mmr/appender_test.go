package mmr

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"mmr/pagestore"
)

func newAppender(t *testing.T, fs pagestore.FS, opts AppenderOptions) (*DiskTree, *Appender) {
	t.Helper()
	dt, _ := openDisk(t, fs)
	a, err := NewAppender(dt, opts)
	if err != nil {
		t.Fatal(err)
	}
	return dt, a
}

func makeEvents(rng *rand.Rand, who, n int) ([][]byte, [][]byte) {
	evs := make([][]byte, n)
	refs := make([][]byte, n)
	for i := range evs {
		evs[i] = []byte(fmt.Sprintf(`{"producer":%d,"n":%d,"r":%d}`, who, i, rng.Uint64()))
		refs[i] = []byte(fmt.Sprintf("p%d:%d", who, i))
	}
	return evs, refs
}

// call records what one Append was given and where it landed.
type call struct {
	first  uint64
	events [][]byte
	refs   [][]byte
}

// checkTiling verifies the calls cover [0, N) exactly once, that every leaf is
// LeafHash(index, event) at its index with its ref, and that the root equals
// a single-threaded rebuild in index order. It returns N.
func checkTiling(t *testing.T, dt *DiskTree, calls []call) uint64 {
	t.Helper()
	var n uint64
	for _, c := range calls {
		n += uint64(len(c.events))
	}
	byIdx := make([][]byte, n)
	refByIdx := make([][]byte, n)
	for _, c := range calls {
		for i, ev := range c.events {
			idx := c.first + uint64(i)
			if idx >= n || byIdx[idx] != nil {
				t.Fatalf("index %d assigned twice or out of [0,%d)", idx, n)
			}
			byIdx[idx], refByIdx[idx] = ev, c.refs[i]
		}
	}
	if dt.Leaves() != n {
		t.Fatalf("tree has %d leaves, appends returned %d", dt.Leaves(), n)
	}
	mem := NewMemTree()
	for i, ev := range byIdx {
		want := LeafHash(uint64(i), ev)
		got, err := dt.Node(LeafPos(uint64(i)))
		if err != nil || got != want {
			t.Fatalf("leaf %d: %v, %v; want LeafHash(%d, its event)", i, got, err, i)
		}
		if ref, _ := dt.LeafRef(uint64(i)); string(ref) != string(refByIdx[i]) {
			t.Fatalf("leaf %d ref %q, want %q", i, ref, refByIdx[i])
		}
		mem.AppendLeaf(want)
	}
	if want, _ := Root(mem, n); dt.Root() != want {
		t.Fatalf("root differs from a single-threaded rebuild")
	}
	return n
}

func TestAppenderSingleProducer(t *testing.T) {
	rng := rand.New(rand.NewPCG(40, 40))
	dt, a := newAppender(t, pagestore.NewMemFS(), AppenderOptions{})
	var calls []call
	var want uint64
	for i := 0; i < 50; i++ {
		evs, refs := makeEvents(rng, 0, 1+rng.IntN(100))
		first, err := a.Append(evs, refs)
		if err != nil {
			t.Fatal(err)
		}
		if first != want {
			t.Fatalf("append %d: first = %d, want %d", i, first, want)
		}
		if dt.Leaves() < first+uint64(len(evs)) {
			t.Fatalf("Append returned before its leaves were committed")
		}
		want += uint64(len(evs))
		calls = append(calls, call{first, evs, refs})
	}
	checkTiling(t, dt, calls)
}

func runProducers(t *testing.T, a *Appender, producers, appends, maxBatch int) []call {
	t.Helper()
	var mu sync.Mutex // test bookkeeping only
	var calls []call
	var wg sync.WaitGroup
	errs := make(chan error, producers)
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(p), 41))
			for i := 0; i < appends; i++ {
				evs, refs := makeEvents(rng, p, 1+rng.IntN(maxBatch))
				first, err := a.Append(evs, refs)
				if err != nil {
					errs <- err
					return
				}
				mu.Lock()
				calls = append(calls, call{first, evs, refs})
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	return calls
}

func TestAppenderConcurrentProducers(t *testing.T) {
	dt, a := newAppender(t, pagestore.NewMemFS(), AppenderOptions{})
	calls := runProducers(t, a, 16, 100, 50)
	n := checkTiling(t, dt, calls)
	st := a.Stats()
	if st.Commits >= uint64(len(calls)) {
		t.Fatalf("%d commits for %d appends: no group commit happened", st.Commits, len(calls))
	}
	if st.Leaves != n {
		t.Fatalf("Stats.Leaves = %d, want %d", st.Leaves, n)
	}
	t.Logf("%d appends from 16 producers, %d leaves: %d durable commits, largest %d leaves",
		len(calls), n, st.Commits, st.LargestCommit)
}

func TestAppenderBatchLargerThanRing(t *testing.T) {
	dt, a := newAppender(t, pagestore.NewMemFS(), AppenderOptions{RingSize: 8})
	calls := runProducers(t, a, 4, 20, 100)
	checkTiling(t, dt, calls)
}

func TestAppenderRejectsBadInputWithoutTicket(t *testing.T) {
	dt, a := newAppender(t, pagestore.NewMemFS(), AppenderOptions{})
	if first, err := a.Append(nil, nil); err != nil || first != 0 {
		t.Fatalf("empty Append = %d, %v; want 0, nil", first, err)
	}
	_, err := a.Append([][]byte{[]byte("a"), []byte("b")}, [][]byte{[]byte("ok"), []byte(strings.Repeat("x", 80))})
	if !errors.Is(err, ErrRefTooLong) {
		t.Fatalf("too-long ref: err = %v", err)
	}
	if _, err := a.Append([][]byte{[]byte("a")}, [][]byte{nil, nil}); err == nil {
		t.Fatal("mismatched refs accepted")
	}
	first, err := a.Append([][]byte{[]byte("a")}, nil)
	if err != nil || first != 0 {
		t.Fatalf("first valid append: %d, %v; want 0 (no ticket consumed earlier)", first, err)
	}
	if dt.Leaves() != 1 || a.Stats().Commits != 1 {
		t.Fatalf("leaves %d, commits %d; want 1, 1", dt.Leaves(), a.Stats().Commits)
	}
}

// producersUntilError runs producers until each gets an error or did
// `appends` appends; it returns the acknowledged calls and every error seen.
func producersUntilError(a *Appender, producers, appends, maxBatch int, seed uint64) ([]call, []error) {
	var mu sync.Mutex
	var calls []call
	var errs []error
	var wg sync.WaitGroup
	for p := 0; p < producers; p++ {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(seed, uint64(p)))
			for i := 0; i < appends; i++ {
				evs, refs := makeEvents(rng, p, 1+rng.IntN(maxBatch))
				first, err := a.Append(evs, refs)
				mu.Lock()
				if err != nil {
					errs = append(errs, err)
					mu.Unlock()
					return
				}
				calls = append(calls, call{first, evs, refs})
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return calls, errs
}

func TestAppenderCloseDrains(t *testing.T) {
	dt, a := newAppender(t, pagestore.NewMemFS(), AppenderOptions{})
	done := make(chan struct{})
	var calls []call
	var errs []error
	go func() {
		calls, errs = producersUntilError(a, 8, 1_000_000, 20, 50)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("producers still running 10s after Close")
	}
	for _, err := range errs {
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("producer error %v, want ErrClosed", err)
		}
	}
	n := checkTiling(t, dt, calls) // everything acknowledged is in the tree, nothing else
	if _, err := a.Append([][]byte{[]byte("late")}, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Append after Close: %v, want ErrClosed", err)
	}
	t.Logf("closed after %d acknowledged leaves in %d appends", n, len(calls))
}

func TestAppenderFailureReleasesWaiters(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		fs := pagestore.NewMemFS()
		dt, a := newAppender(t, fs, AppenderOptions{})
		fs.CrashAfter(int(5 + seed*7))
		done := make(chan struct{})
		var calls []call
		var errs []error
		go func() {
			calls, errs = producersUntilError(a, 8, 200, 30, seed)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("seed %d: producers hung after the disk failed", seed)
		}
		if len(errs) == 0 {
			t.Fatalf("seed %d: the disk failed but no producer saw an error", seed)
		}
		for _, err := range errs {
			if !errors.Is(err, ErrBroken) {
				t.Fatalf("seed %d: producer error %v, want ErrBroken", seed, err)
			}
			if !errors.Is(err, pagestore.ErrCrashed) {
				t.Fatalf("seed %d: error %v does not carry the disk error", seed, err)
			}
		}
		for _, c := range calls {
			if c.first+uint64(len(c.events)) > dt.Leaves() {
				t.Fatalf("seed %d: an acknowledged range ends at %d past the committed size %d", seed, c.first+uint64(len(c.events)), dt.Leaves())
			}
		}
		if _, err := a.Append([][]byte{[]byte("after")}, nil); !errors.Is(err, ErrBroken) {
			t.Fatalf("seed %d: Append after failure: %v", seed, err)
		}
		if err := a.Close(); !errors.Is(err, ErrBroken) {
			t.Fatalf("seed %d: Close after failure: %v, want the failure", seed, err)
		}
	}
}

func TestAppenderCrashRecoveryAcrossSeeds(t *testing.T) {
	if testing.Short() {
		t.Skip("200-seed run skipped with -short")
	}
	totalAcked, totalRecovered := uint64(0), uint64(0)
	for seed := uint64(1); seed <= 200; seed++ {
		rng := rand.New(rand.NewPCG(seed, 42))
		fs := pagestore.NewMemFS()
		_, a := newAppender(t, fs, AppenderOptions{RingSize: 64})
		fs.CrashAfter(5 + rng.IntN(60))
		calls, _ := producersUntilError(a, 8, 50, 30, seed)
		reserved := a.ticket.Load()
		a.Close()
		fs.Crash(rng)

		dt, _, err := OpenDiskTree(fs, smallDisk) // re-hashes every inner node against the root
		if err != nil {
			t.Fatalf("seed %d: reopen: %v", seed, err)
		}
		size := dt.Leaves()
		if size > reserved {
			t.Fatalf("seed %d: %d leaves recovered, only %d were ever reserved", seed, size, reserved)
		}
		for _, c := range calls {
			for i, ev := range c.events {
				idx := c.first + uint64(i)
				if idx >= size {
					t.Fatalf("seed %d: acknowledged leaf %d lost (recovered size %d)", seed, idx, size)
				}
				if got, _ := dt.Node(LeafPos(idx)); got != LeafHash(idx, ev) {
					t.Fatalf("seed %d: acknowledged leaf %d has the wrong hash", seed, idx)
				}
			}
			totalAcked += uint64(len(c.events))
		}
		totalRecovered += size
		a2, err := NewAppender(dt, AppenderOptions{}) // keeps going from the recovered size
		if err != nil {
			t.Fatal(err)
		}
		more := runProducers(t, a2, 4, 5, 20)
		for _, c := range more {
			if c.first < size {
				t.Fatalf("seed %d: new append got index %d below the recovered size %d", seed, c.first, size)
			}
		}
		a2.Close()
		dt.Close()
	}
	t.Logf("200 crashes with 8 concurrent producers: %d acknowledged leaves, all recovered; %d leaves recovered in total (the rest were in flight)", totalAcked, totalRecovered)
}
