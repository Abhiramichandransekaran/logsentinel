package main

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"mmr"
	"mmr/pagestore"
)

func events(rng *rand.Rand, from uint64, n int) ([]mmr.Hash, [][]byte) {
	leaves := make([]mmr.Hash, n)
	refs := make([][]byte, n)
	for i := range leaves {
		idx := from + uint64(i)
		leaves[i] = mmr.LeafHash(idx, []byte(fmt.Sprintf(`{"seq":%d,"actor":"svc-%d","action":"auth.login"}`, idx, rng.IntN(50))))
		refs[i] = []byte(fmt.Sprintf("demo-auth:%d", idx+1))
	}
	return leaves, refs
}

func mustOpen(fs pagestore.FS, opts mmr.DiskOptions) (*mmr.DiskTree, mmr.RecoveryReport) {
	dt, rep, err := mmr.OpenDiskTree(fs, opts)
	if err != nil {
		fmt.Println("  !! open failed:", err)
		os.Exit(1)
	}
	return dt, rep
}

// crashAndRot runs on a simulated disk (pagestore.MemFS) that can lose power
// mid-write, tearing 512-byte sectors, and can rot bits.
func crashAndRot() {
	banner("4. Disk: power cut during a commit, then bit rot (simulated disk)")
	rng := rand.New(rand.NewPCG(7, 7))
	fs := pagestore.NewMemFS()
	opts := mmr.DiskOptions{Pages: pagestore.Options{SegmentPages: 32}}
	dt, _ := mustOpen(fs, opts)
	for b := 0; b < 3; b++ {
		l, r := events(rng, dt.Leaves(), 500)
		if err := dt.Append(l, r); err != nil {
			fmt.Println("  !!", err)
			os.Exit(1)
		}
	}
	acked, ackedRoot := dt.Leaves(), dt.Root()
	fmt.Printf("3 commits acknowledged: %d events, root %s\n", acked, short(ackedRoot))

	fs.CrashAfter(6)
	l, r := events(rng, dt.Leaves(), 500)
	err := dt.Append(l, r)
	fmt.Printf("4th commit (500 events): power cut while writing pages -> %v\n", err)
	fs.Crash(rng)

	dt, rep := mustOpen(fs, opts)
	torn := rep.Nodes.TornDiscarded + rep.Refs.TornDiscarded
	fmt.Printf("reopen: %d torn/unfinished pages thrown away, epoch %d, %d events\n", torn, rep.Epoch, dt.Leaves())
	ok := dt.Leaves() == acked && dt.Root() == ackedRoot
	check(ok, "VALID: every acknowledged event is back, root unchanged; the unacknowledged commit is gone", "INVALID")
	expect(ok, "crash recovery changed the committed log")
	dt.Close()

	// Bit rot while the tree is open: a tiny cache makes reads go to disk.
	opts.Pages.CachePages = 2
	dt, _ = mustOpen(fs, opts)
	for _, d := range []struct {
		file string
		page int64
	}{{"nodes-000000.seg", 0}, {"nodes-000000.seg", 17}, {"refs-000000.seg", 5}} { // three different stripes
		fs.FlipBit(d.file, d.page*pagestore.PageSize+rng.Int64N(pagestore.PageSize), uint(rng.IntN(8)))
	}
	fmt.Println("bit rot: one random bit flipped in node pages 0 and 17 and leaf-reference page 5 (three different stripes)")
	slowest, bad := readAll(dt)
	fmt.Printf("read all %d nodes and %d leaf references: %d pages rebuilt from parity while reading, slowest read %v\n",
		mmr.NodeCount(dt.Leaves()), dt.Leaves(), dt.Repairs(), slowest.Round(time.Microsecond))
	ok = bad == 0 && dt.Repairs() == 3 && dt.Root() == ackedRoot && slowest < 50*time.Millisecond
	check(ok, "REPAIRED: all nodes correct, each repair well under the 50 ms budget", "NOT REPAIRED")
	expect(ok, "bit rot not repaired")

	for _, p := range []int64{1, 2} { // two pages of the same stripe
		fs.FlipBit("nodes-000000.seg", p*pagestore.PageSize+100, 3)
	}
	_, bad = readAll(dt)
	fmt.Printf("double fault: bits flipped in node pages 1 and 2 (same 16-page stripe) -> %d nodes unreadable\n", bad)
	check(bad > 0, "UNREPAIRABLE (expected): one parity page can rebuild one bad page per stripe; milestone 4 rebuilds from PostgreSQL",
		"repaired?! (unexpected)")
	expect(bad > 0, "a double fault was reported as repaired")
	dt.Close()
}

// readAll reads every node and leaf reference and returns the slowest read
// and the number of unrepairable records.
func readAll(dt *mmr.DiskTree) (time.Duration, int) {
	var slowest time.Duration
	bad := 0
	timed := func(read func() error) {
		start := time.Now()
		err := read()
		slowest = max(slowest, time.Since(start))
		if errors.Is(err, pagestore.ErrUnrepairable) {
			bad++
		}
	}
	for pos := uint64(0); pos < mmr.NodeCount(dt.Leaves()); pos++ {
		timed(func() error { _, err := dt.Node(pos); return err })
	}
	for i := uint64(0); i < dt.Leaves(); i++ {
		timed(func() error { _, err := dt.LeafRef(i); return err })
	}
	return slowest, bad
}

// realDisk appends n events of 10-event appends from 1, 4 and 16 producer
// goroutines through the lock-free Appender, on a real directory.
func realDisk(runFor time.Duration) {
	banner(fmt.Sprintf("5. Real disk: lock-free group commit, appends of 10 events, %v per run", runFor))
	for _, producers := range []int{1, 4, 16} {
		dir, err := os.MkdirTemp("", "mmr-demo-*")
		if err != nil {
			fmt.Println("  !!", err)
			os.Exit(1)
		}
		fs, _ := pagestore.NewOSFS(dir)
		dt, _ := mustOpen(fs, mmr.DiskOptions{})
		a, err := mmr.NewAppender(dt, mmr.AppenderOptions{})
		if err != nil {
			fmt.Println("  !!", err)
			os.Exit(1)
		}
		deadline := time.Now().Add(runFor)
		var acked atomic.Int64
		var wg sync.WaitGroup
		var failures atomic.Int64
		start := time.Now()
		for p := 0; p < producers; p++ {
			wg.Add(1)
			go func(p int) {
				defer wg.Done()
				for i := 0; time.Now().Before(deadline); i++ {
					evs := make([][]byte, 10)
					for k := range evs {
						evs[k] = []byte(fmt.Sprintf(`{"producer":%d,"i":%d,"k":%d}`, p, i, k))
					}
					if _, err := a.Append(evs, nil); err == nil {
						acked.Add(10)
					} else {
						failures.Add(1)
						return
					}
				}
			}(p)
		}
		wg.Wait()
		el := time.Since(start)
		a.Close()
		st := a.Stats()
		total := dt.Leaves()
		fmt.Printf("%2d producer(s): %v  %8.0f events/s  %5d durable commits  %6.1f events per commit\n",
			producers, el.Round(time.Millisecond), float64(total)/el.Seconds(), st.Commits, float64(st.Leaves)/float64(max(st.Commits, 1)))

		// Rebuild the tree single-threaded from the stored leaf hashes: same root?
		mem := mmr.NewMemTree()
		for i := uint64(0); i < total; i++ {
			h, _ := dt.Node(mmr.LeafPos(i))
			mem.AppendLeaf(h)
		}
		root, _ := mmr.Root(mem, total)
		ok := failures.Load() == 0 && total == uint64(acked.Load()) && root == dt.Root()
		expect(ok, fmt.Sprintf("%d producers: tree differs from a single-threaded rebuild", producers))
		if producers == 16 {
			dt.Close()
			fs2, _ := pagestore.NewOSFS(dir)
			start := time.Now()
			dt2, rep := mustOpen(fs2, mmr.DiskOptions{})
			fmt.Printf("direct I/O: %v; reopen of %d events: %v (scrubbed %d pages, re-hashed every inner node)\n",
				fs.DirectIO(), total, time.Since(start).Round(time.Millisecond), rep.Nodes.Scanned+rep.Refs.Scanned)
			ok = ok && dt2.Root() == root
			dt2.Close()
			check(ok, "VALID: every run's root equals a single-threaded rebuild, and survives a reopen", "INVALID")
		} else {
			dt.Close()
		}
		os.RemoveAll(dir)
	}
}
