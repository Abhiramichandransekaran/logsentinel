package pagestore

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testRec = 32

var smallSegs = Options{SegmentPages: 32}

func randRecords(rng *rand.Rand, n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, testRec)
		for j := range out[i] {
			out[i][j] = byte(rng.Uint32())
		}
	}
	return out
}

// buildLog appends batches, syncing and publishing each, and returns the log
// and every record in order.
func buildLog(t *testing.T, fs FS, rng *rand.Rand, batches int, opts Options) (*Log, [][]byte) {
	t.Helper()
	l, _, err := OpenLog(fs, "nodes", KindNode, testRec, 0, 0, 1, opts)
	if err != nil {
		t.Fatal(err)
	}
	var all [][]byte
	for b := 0; b < batches; b++ {
		recs := randRecords(rng, 1+rng.IntN(400))
		if err := l.Append(recs); err != nil {
			t.Fatal(err)
		}
		if err := l.Sync(); err != nil {
			t.Fatal(err)
		}
		l.Publish()
		all = append(all, recs...)
	}
	return l, all
}

func checkAll(t *testing.T, l *Log, all [][]byte) {
	t.Helper()
	if l.Records() != uint64(len(all)) {
		t.Fatalf("Records = %d, want %d", l.Records(), len(all))
	}
	for i, want := range all {
		got, err := l.Record(uint64(i))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("record %d: %x, %v; want %x", i, got, err, want)
		}
	}
}

func reopen(t *testing.T, fs FS, l *Log, opts Options) (*Log, LogReport) {
	t.Helper()
	pages, records := l.Pages(), l.Records()
	l.Close()
	l2, rep, err := OpenLog(fs, "nodes", KindNode, testRec, pages, records, 2, opts)
	if err != nil {
		t.Fatal(err)
	}
	return l2, rep
}

func TestLogAppendReadAcrossSegments(t *testing.T) {
	fs := NewMemFS()
	l, all := buildLog(t, fs, rand.New(rand.NewPCG(1, 1)), 40, smallSegs)
	checkAll(t, l, all)
	if segs := strings.Count(strings.Join(fs.Files(), " "), ".seg"); segs < 3 {
		t.Fatalf("%d segment files, want >= 3 (pages: %d)", segs, l.Pages())
	}
	l2, rep := reopen(t, fs, l, smallSegs)
	checkAll(t, l2, all)
	if rep.Repaired != 0 || rep.TornDiscarded != 0 || rep.ParityRewritten != 0 || len(rep.Unrepairable) != 0 {
		t.Fatalf("clean reopen reported work: %+v", rep)
	}
	if rep.Scanned != int(l2.Pages()) {
		t.Fatalf("scanned %d pages, want %d", rep.Scanned, l2.Pages())
	}
}

// recordingFS remembers every WriteAt offset per file.
type recordingFS struct {
	FS
	mu     sync.Mutex
	writes map[string][]int64
}

type recordingFile struct {
	File
	fs   *recordingFS
	name string
}

func (r *recordingFS) Open(name string) (File, error) {
	f, err := r.FS.Open(name)
	return &recordingFile{f, r, name}, err
}

func (f *recordingFile) WriteAt(p []byte, off int64) (int, error) {
	f.fs.mu.Lock()
	f.fs.writes[f.name] = append(f.fs.writes[f.name], off)
	f.fs.mu.Unlock()
	return f.File.WriteAt(p, off)
}

func TestLogPagesAreWriteOnce(t *testing.T) {
	rfs := &recordingFS{FS: NewMemFS(), writes: map[string][]int64{}}
	buildLog(t, rfs, rand.New(rand.NewPCG(2, 2)), 50, smallSegs)
	for name, offs := range rfs.writes {
		if !strings.HasSuffix(name, ".seg") {
			continue
		}
		seen := map[int64]bool{}
		for _, o := range offs {
			if seen[o] {
				t.Fatalf("%s: page at offset %d written twice", name, o)
			}
			seen[o] = true
		}
	}
}

// flipOnePerStripe flips one random bit in one random committed page of each
// chosen stripe and returns the damaged page numbers.
func flipOnePerStripe(fs *MemFS, l *Log, rng *rand.Rand, stripes []uint64) []uint64 {
	var damaged []uint64
	seg := uint64(l.opts.SegmentPages)
	for _, s := range stripes {
		first := s * stripePages
		last := min(first+stripePages, l.Pages()) - 1
		p := first + rng.Uint64N(last-first+1)
		off := int64(p%seg) * PageSize
		fs.FlipBit(fmt.Sprintf("nodes-%06d.seg", p/seg), off+rng.Int64N(PageSize), uint(rng.IntN(8)))
		damaged = append(damaged, p)
	}
	return damaged
}

// allStripes lists the stripe numbers (global: page/16) of the log's pages.
func allStripes(l *Log) []uint64 {
	var s []uint64
	for i := uint64(0); i*stripePages < l.Pages(); i++ {
		s = append(s, i)
	}
	return s
}

func TestLogReadRepairsBitRot(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(3, 3))
	l, all := buildLog(t, fs, rng, 20, smallSegs)
	damaged := flipOnePerStripe(fs, l, rng, allStripes(l))
	var slowest time.Duration
	for i, want := range all {
		start := time.Now()
		got, err := l.Record(uint64(i))
		slowest = max(slowest, time.Since(start))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if int(l.Repairs()) != len(damaged) {
		t.Fatalf("Repairs = %d, want %d damaged pages", l.Repairs(), len(damaged))
	}
	if slowest > 50*time.Millisecond {
		t.Fatalf("slowest read (with repair) took %v, limit 50ms", slowest)
	}
	t.Logf("%d pages repaired on read, slowest read %v", len(damaged), slowest)
	l2, rep := reopen(t, fs, l, smallSegs) // repaired pages were written back
	if rep.Repaired != 0 {
		t.Fatalf("reopen repaired %d pages again: read-path repairs were not written back", rep.Repaired)
	}
	checkAll(t, l2, all)
}

func TestLogOpenScrubRepairs(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(4, 4))
	l, all := buildLog(t, fs, rng, 20, smallSegs)
	damaged := flipOnePerStripe(fs, l, rng, allStripes(l))
	l2, rep := reopen(t, fs, l, smallSegs)
	if rep.Repaired != len(damaged) || len(rep.Unrepairable) != 0 {
		t.Fatalf("report %+v, want %d repaired", rep, len(damaged))
	}
	checkAll(t, l2, all)
	if l2.Repairs() != 0 {
		t.Fatalf("reads needed %d repairs after the scrub", l2.Repairs())
	}
}

func TestLogDoubleFaultInStripe(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(5, 5))
	l, all := buildLog(t, fs, rng, 20, smallSegs)
	// Damage pages 1 and 2 (stripe 0).
	for _, p := range []int64{1, 2} {
		fs.FlipBit("nodes-000000.seg", p*PageSize+100, 1)
	}
	starts := l.snapshot().starts
	for i := range all {
		_, err := l.Record(uint64(i))
		inBad := uint64(i) >= starts[1] && uint64(i) < starts[3]
		if inBad && !errors.Is(err, ErrUnrepairable) {
			t.Fatalf("record %d on a double-faulted page: err = %v, want ErrUnrepairable", i, err)
		}
		if !inBad && err != nil {
			t.Fatalf("record %d in a healthy page: %v", i, err)
		}
	}
	_, rep := reopen(t, fs, l, smallSegs)
	if !slices.Equal(rep.Unrepairable, []uint64{1, 2}) {
		t.Fatalf("Unrepairable = %v, want [1 2]", rep.Unrepairable)
	}
}

func TestLogStaleParityRewritten(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(6, 6))
	l, all := buildLog(t, fs, rng, 20, smallSegs)
	fs.FlipBit("nodes-000000.par", 500, 2) // parity of stripe 0
	l2, rep := reopen(t, fs, l, smallSegs)
	if rep.ParityRewritten < 1 {
		t.Fatalf("ParityRewritten = %d, want >= 1", rep.ParityRewritten)
	}
	fs.FlipBit("nodes-000000.seg", 3*PageSize+77, 4) // now a data page in stripe 0
	checkAll(t, l2, all)
	if l2.Repairs() != 1 {
		t.Fatalf("Repairs = %d, want 1 (with the rewritten parity)", l2.Repairs())
	}
}

func TestLogDiscardsPagesBeyondCommit(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(7, 7))
	l, all := buildLog(t, fs, rng, 3, smallSegs)
	pages, records := l.Pages(), l.Records()
	if err := l.Append(randRecords(rng, 500)); err != nil { // written, never committed
		t.Fatal(err)
	}
	l.Sync()
	l.Close()
	l2, rep, err := OpenLog(fs, "nodes", KindNode, testRec, pages, records, 2, smallSegs)
	if err != nil {
		t.Fatal(err)
	}
	if rep.TornDiscarded == 0 {
		t.Fatalf("TornDiscarded = 0, want the uncommitted pages discarded: %+v", rep)
	}
	if _, err := l2.Record(records); !errors.Is(err, ErrRange) {
		t.Fatalf("record past the commit: err = %v, want ErrRange", err)
	}
	// The parity of the last stripe now matches its committed pages: a repair
	// there works. (Damage it before any read, so the page is not cached.)
	last := pages - 1
	seg := uint64(smallSegs.SegmentPages)
	fs.FlipBit(fmt.Sprintf("nodes-%06d.seg", last/seg), int64(last%seg)*PageSize+9, 0)
	checkAll(t, l2, all)
	if l2.Repairs() != 1 {
		t.Fatalf("Repairs = %d, want 1", l2.Repairs())
	}
	// And the log keeps growing from the commit point.
	more := randRecords(rng, 50)
	if err := l2.Append(more); err != nil {
		t.Fatal(err)
	}
	l2.Sync()
	l2.Publish()
	checkAll(t, l2, append(all, more...))
}

func TestLogConcurrentReadsDuringRepair(t *testing.T) {
	fs := NewMemFS()
	rng := rand.New(rand.NewPCG(8, 8))
	opts := Options{SegmentPages: 32, CachePages: 4} // tiny cache: damaged pages get re-read
	l, all := buildLog(t, fs, rng, 20, opts)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	stop := make(chan struct{})
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(seed uint64) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(seed, 9))
			for {
				select {
				case <-stop:
					return
				default:
				}
				i := r.IntN(len(all))
				got, err := l.Record(uint64(i))
				if err != nil || !bytes.Equal(got, all[i]) {
					errs <- fmt.Errorf("record %d: %v", i, err)
					return
				}
			}
		}(uint64(g))
	}
	// Always damage the first page of a stripe, so a stripe never holds two
	// bad pages at once (that would be an unrepairable double fault).
	stripes := allStripes(l)
	seg := uint64(opts.SegmentPages)
	for round := 0; round < 20; round++ {
		p := stripes[rng.IntN(len(stripes))] * stripePages
		fs.FlipBit(fmt.Sprintf("nodes-%06d.seg", p/seg), int64(p%seg)*PageSize+rng.Int64N(PageSize), uint(rng.IntN(8)))
		time.Sleep(2 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	t.Logf("%d read-path repairs while 8 readers ran", l.Repairs())
}

// TestLogReadPathHasNoSharedMutex: the spec allows no global locks. The only
// mutex a Log may hold is openMu, taken by the writer side the first time a
// segment file is opened (readers look files up in an atomic map first);
// per-stripe repair locks live in a sync.Map, not in a field.
func TestLogReadPathHasNoSharedMutex(t *testing.T) {
	typ := reflect.TypeOf(Log{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Type == reflect.TypeOf(sync.Mutex{}) || f.Type == reflect.TypeOf(sync.RWMutex{}) {
			if f.Name != "openMu" {
				t.Errorf("Log.%s is a %s shared by every caller", f.Name, f.Type)
			}
		}
	}
}

func BenchmarkParallelRecord(b *testing.B) {
	fs := NewMemFS()
	l, _, _ := OpenLog(fs, "nodes", KindNode, testRec, 0, 0, 1, Options{})
	rng := rand.New(rand.NewPCG(9, 9))
	l.Append(randRecords(rng, 4000))
	l.Sync()
	l.Publish()
	b.RunParallel(func(pb *testing.PB) {
		r := rand.New(rand.NewPCG(rng.Uint64(), 1))
		for pb.Next() {
			if _, err := l.Record(r.Uint64N(4000)); err != nil {
				b.Fatal(err)
			}
		}
	})
}
