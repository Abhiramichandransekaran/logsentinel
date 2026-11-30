package pagestore

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"sync/atomic"
)

// A Log stores fixed-size records in write-once pages spread over segment
// files of Options.SegmentPages pages ("<name>-NNNNNN.seg"), with one XOR
// parity page per stripe of 16 pages in "<name>-NNNNNN.par".
//
// Write-once: Append always starts a fresh page and never rewrites a page that
// already holds records, so a write torn by a crash can only damage pages
// that were never committed. Pages may be partly full; each header's start
// index says which records it holds, and an in-memory list of page starts
// (rebuilt at open) finds the page of a record by binary search.
//
// One goroutine may call Append/Sync/Publish; any number may call Record
// concurrently. Readers see only what was last published.

const stripePages = 16

var (
	// ErrUnrepairable means a page is damaged and its stripe's parity cannot
	// rebuild it (a second page of the stripe is damaged too, or the parity is).
	ErrUnrepairable = errors.New("pagestore: page damaged beyond parity repair")
	// ErrRange means a record index at or past the published end of the log.
	ErrRange = errors.New("pagestore: record index out of range")
)

// Options tune the store.
type Options struct {
	SegmentPages int // pages per segment file; default 16,384 (64 MiB); a multiple of 16
	CachePages   int // pages kept in the read cache; default 1,024 (4 MiB)
}

func (o *Options) defaults() error {
	if o.SegmentPages == 0 {
		o.SegmentPages = 16384
	}
	if o.CachePages == 0 {
		o.CachePages = 1024
	}
	if o.SegmentPages%stripePages != 0 || o.SegmentPages < 0 {
		return fmt.Errorf("pagestore: SegmentPages %d is not a positive multiple of %d", o.SegmentPages, stripePages)
	}
	return nil
}

// LogReport says what OpenLog found and fixed.
type LogReport struct {
	Scanned         int      // committed pages checked
	Repaired        int      // damaged pages rebuilt from parity
	ParityRewritten int      // parity pages that did not match their stripe
	TornDiscarded   int      // pages past the commit point thrown away
	Unrepairable    []uint64 // damaged pages parity could not rebuild
}

type logSnap struct {
	pages, records uint64
	starts         []uint64 // first record index of each page
}

// Log is one record log. See the package and type comments.
type Log struct {
	fs      FS
	name    string
	kind    uint8
	recSize int
	perPage int
	epoch   uint32
	opts    Options

	// writer state (one goroutine)
	pages, records uint64
	starts         []uint64
	dirty          map[File]bool

	snap atomic.Pointer[logSnap]

	// Open segment files, looked up without locking: the maps are replaced
	// (copy-on-write) when a file is first opened; openMu only serialises
	// those rare first opens, so readers of open files never take it.
	openMu sync.Mutex
	segs   atomic.Pointer[map[uint64]File]
	pars   atomic.Pointer[map[uint64]File]

	stripeMu sync.Map // global stripe number -> *sync.Mutex (repairs only)

	// Direct-mapped read cache: page p lives in cache[p % len(cache)].
	cache []atomic.Pointer[cachedPage]

	repairs atomic.Int64
}

type cachedPage struct {
	p    uint64
	data []byte
}

// OpenLog opens a log whose last commit holds committedPages pages and
// committedRecords records. It checks every committed page, rebuilds damaged
// ones from parity, rewrites parity that no longer matches its stripe, and
// throws away pages written after the commit point (a crash's torn tail).
// epoch is this run's generation; pages it writes carry it.
func OpenLog(fs FS, name string, kind uint8, recSize int, committedPages, committedRecords uint64, epoch uint32, opts Options) (*Log, LogReport, error) {
	if err := opts.defaults(); err != nil {
		return nil, LogReport{}, err
	}
	if recSize <= 0 || recSize > PayloadSize {
		return nil, LogReport{}, fmt.Errorf("pagestore: record size %d", recSize)
	}
	l := &Log{
		fs: fs, name: name, kind: kind, recSize: recSize, perPage: PayloadSize / recSize,
		epoch: epoch, opts: opts, dirty: map[File]bool{},
		cache: make([]atomic.Pointer[cachedPage], opts.CachePages),
	}
	l.segs.Store(&map[uint64]File{})
	l.pars.Store(&map[uint64]File{})
	rep, err := l.recover(committedPages, committedRecords)
	if err != nil {
		l.Close()
		return nil, rep, err
	}
	l.pages, l.records = committedPages, committedRecords
	l.Publish()
	return l, rep, nil
}

func (l *Log) recover(cPages, cRecords uint64) (LogReport, error) {
	var rep LogReport
	var running uint64
	acc := make([]byte, PageSize) // XOR of the current stripe's committed pages
	stripeBad := false
	for p := uint64(0); p < cPages; p++ {
		raw, err := l.readRaw(p)
		if err != nil {
			return rep, err
		}
		h, err := l.check(raw, running, -1)
		if err != nil {
			if rebuilt, rerr := l.rebuild(p, running, -1); rerr == nil {
				if err := l.writeRaw(p, rebuilt, true); err != nil {
					return rep, err
				}
				raw, h = rebuilt, mustHeader(rebuilt)
				rep.Repaired++
				err = nil
			}
		}
		if err != nil {
			// Unrepairable: take its record count from the next readable page.
			rep.Unrepairable = append(rep.Unrepairable, p)
			stripeBad = true
			l.starts = append(l.starts, running)
			running = l.nextStart(p, cPages, cRecords, running)
		} else {
			rep.Scanned++
			l.starts = append(l.starts, running)
			running += uint64(h.Count)
			xorInto(acc, raw)
		}
		if p%stripePages == stripePages-1 || p == cPages-1 {
			if !stripeBad {
				par, err := l.readParity(p)
				if err != nil {
					return rep, err
				}
				if !bytes.Equal(par, acc) {
					if err := l.writeParity(p, acc); err != nil {
						return rep, err
					}
					rep.ParityRewritten++
				}
			}
			clear(acc)
			stripeBad = false
		}
	}
	if running != cRecords && len(rep.Unrepairable) == 0 {
		return rep, fmt.Errorf("%w: %s: committed pages hold %d records, the commit says %d", ErrPageCorrupt, l.name, running, cRecords)
	}
	torn, err := l.discardBeyond(cPages)
	rep.TornDiscarded = torn
	if err != nil {
		return rep, err
	}
	return rep, l.Sync()
}

// nextStart finds the first record of the next readable page after p.
func (l *Log) nextStart(p, cPages, cRecords, running uint64) uint64 {
	for q := p + 1; q < cPages; q++ {
		raw, err := l.readRaw(q)
		if err != nil {
			continue
		}
		if h, _, err := DecodePage(raw); err == nil && h.Start >= running {
			return h.Start
		}
	}
	return cRecords
}

// discardBeyond truncates the log to its first cPages pages: the active
// segment is cut at the commit point and later segment files are removed.
// It returns how many non-empty pages were thrown away.
func (l *Log) discardBeyond(cPages uint64) (int, error) {
	sp := uint64(l.opts.SegmentPages)
	lastSeg, keep := uint64(0), uint64(0)
	if cPages > 0 {
		lastSeg = (cPages - 1) / sp
		keep = cPages - lastSeg*sp
	}
	torn := 0
	countNonZero := func(f File, fromPage uint64) (int, error) {
		size, err := f.Size()
		if err != nil {
			return 0, err
		}
		n := 0
		buf := AlignedBuffer(PageSize)
		for off := int64(fromPage) * PageSize; off < size; off += PageSize {
			k, err := f.ReadAt(buf, off)
			if err != nil && !errors.Is(err, io.EOF) {
				return 0, err
			}
			clear(buf[k:])
			if !bytes.Equal(buf, zeroPage) {
				n++
			}
		}
		return n, nil
	}
	seg, err := l.segFile(lastSeg)
	if err != nil {
		return 0, err
	}
	n, err := countNonZero(seg, keep)
	if err != nil {
		return 0, err
	}
	torn += n
	if size, _ := seg.Size(); size > int64(keep)*PageSize {
		if err := seg.Truncate(int64(keep) * PageSize); err != nil {
			return torn, err
		}
		l.dirty[seg] = true
	}
	par, err := l.parFile(lastSeg)
	if err != nil {
		return torn, err
	}
	keepStripes := (keep + stripePages - 1) / stripePages
	if size, _ := par.Size(); size > int64(keepStripes)*PageSize {
		if err := par.Truncate(int64(keepStripes) * PageSize); err != nil {
			return torn, err
		}
		l.dirty[par] = true
	}
	for s := lastSeg + 1; ; s++ {
		name := l.segName(s, "seg")
		ok, err := l.fs.Exists(name)
		if err != nil || !ok {
			return torn, err
		}
		f, err := l.fs.Open(name)
		if err != nil {
			return torn, err
		}
		n, err := countNonZero(f, 0)
		f.Close()
		if err != nil {
			return torn, err
		}
		torn += n
		if err := l.fs.Remove(name); err != nil {
			return torn, err
		}
		if ok, _ := l.fs.Exists(l.segName(s, "par")); ok {
			if err := l.fs.Remove(l.segName(s, "par")); err != nil {
				return torn, err
			}
		}
	}
}

var zeroPage = make([]byte, PageSize)

// Append writes records (each exactly the record size) into fresh pages and
// updates parity. Nothing is durable until Sync, nor visible until Publish.
func (l *Log) Append(records [][]byte) error {
	for _, r := range records {
		if len(r) != l.recSize {
			return fmt.Errorf("pagestore: record of %d bytes, want %d", len(r), l.recSize)
		}
	}
	payload := make([]byte, 0, PayloadSize)
	for i := 0; i < len(records); i += l.perPage {
		chunk := records[i:min(i+l.perPage, len(records))]
		payload = payload[:0]
		for _, r := range chunk {
			payload = append(payload, r...)
		}
		p := l.pages
		page := AlignedBuffer(PageSize)
		EncodePage(page, PageHeader{Kind: l.kind, Count: uint16(len(chunk)), Epoch: l.epoch, Start: l.records}, payload)
		if err := l.writePageWithParity(p, page); err != nil {
			return err
		}
		l.pages++
		l.records += uint64(len(chunk))
		l.starts = append(l.starts, l.records-uint64(len(chunk)))
	}
	return nil
}

// writePageWithParity writes a fresh page and XORs it into its stripe's
// parity, holding the stripe lock so a concurrent repair sees both or neither.
func (l *Log) writePageWithParity(p uint64, page []byte) error {
	mu := l.stripeLock(p)
	mu.Lock()
	defer mu.Unlock()
	if err := l.writeRaw(p, page, true); err != nil {
		return err
	}
	par, err := l.readParity(p)
	if err != nil {
		return err
	}
	xorInto(par, page)
	return l.writeParity(p, par)
}

// Sync makes everything written so far durable.
func (l *Log) Sync() error {
	files := make([]File, 0, len(l.dirty))
	for f := range l.dirty {
		files = append(files, f)
	}
	clear(l.dirty)
	for _, f := range files {
		if err := f.Sync(); err != nil {
			l.markDirty(f) // still unsynced: keep it for the next attempt
			return err
		}
	}
	return nil
}

// Publish makes everything appended so far visible to Record.
func (l *Log) Publish() {
	l.snap.Store(&logSnap{pages: l.pages, records: l.records, starts: l.starts[:l.pages:l.pages]})
}

func (l *Log) snapshot() *logSnap { return l.snap.Load() }

// Pages and Records are the published counts.
func (l *Log) Pages() uint64   { return l.snapshot().pages }
func (l *Log) Records() uint64 { return l.snapshot().records }

// Pending returns the written (possibly unpublished) counts.
func (l *Log) Pending() (pages, records uint64) { return l.pages, l.records }

// Repairs is the number of pages rebuilt from parity by Record.
func (l *Log) Repairs() int64 { return l.repairs.Load() }

// Record returns a copy of record i. A page that fails its checks is rebuilt
// from parity, written back and returned; only that page's stripe waits.
func (l *Log) Record(i uint64) ([]byte, error) {
	s := l.snapshot()
	if i >= s.records {
		return nil, ErrRange
	}
	p := uint64(sort.Search(len(s.starts), func(x int) bool { return s.starts[x] > i }) - 1)
	start := s.starts[p]
	end := s.records
	if p+1 < uint64(len(s.starts)) {
		end = s.starts[p+1]
	}
	page, err := l.page(p, start, int(end-start))
	if err != nil {
		return nil, err
	}
	off := HeaderSize + int(i-start)*l.recSize
	return bytes.Clone(page[off : off+l.recSize]), nil
}

func (l *Log) page(p, start uint64, count int) ([]byte, error) {
	slot := &l.cache[p%uint64(len(l.cache))]
	if c := slot.Load(); c != nil && c.p == p {
		return c.data, nil
	}
	raw, err := l.readRaw(p)
	if err != nil {
		return nil, err
	}
	if _, err := l.check(raw, start, count); err != nil {
		if raw, err = l.repair(p, start, count); err != nil {
			return nil, err
		}
	}
	slot.Store(&cachedPage{p: p, data: raw}) // replaces whatever page shared the slot
	return raw, nil
}

func (l *Log) repair(p, start uint64, count int) ([]byte, error) {
	mu := l.stripeLock(p)
	mu.Lock()
	defer mu.Unlock()
	raw, err := l.readRaw(p) // another reader may have repaired it meanwhile
	if err != nil {
		return nil, err
	}
	if _, err := l.check(raw, start, count); err == nil {
		return raw, nil
	}
	rebuilt, err := l.rebuild(p, start, count)
	if err != nil {
		return nil, err
	}
	if err := l.writeRaw(p, rebuilt, false); err != nil { // the writer's dirty set is not ours
		return nil, err
	}
	seg, err := l.segFile(p / uint64(l.opts.SegmentPages))
	if err != nil {
		return nil, err
	}
	if err := seg.Sync(); err != nil {
		return nil, err
	}
	l.repairs.Add(1)
	return rebuilt, nil
}

// rebuild reconstructs page p as its stripe's parity XOR the stripe's other
// 15 pages, and accepts the result only if it passes every page check.
func (l *Log) rebuild(p, start uint64, count int) ([]byte, error) {
	out, err := l.readParity(p)
	if err != nil {
		return nil, err
	}
	first := p / stripePages * stripePages
	for q := first; q < first+stripePages; q++ {
		if q == p {
			continue
		}
		raw, err := l.readRaw(q)
		if err != nil {
			return nil, err
		}
		xorInto(out, raw)
	}
	if _, err := l.check(out, start, count); err != nil {
		return nil, ErrUnrepairable
	}
	return out, nil
}

// check validates a page: CRC, kind, epoch not from the future, the expected
// first record and (when known, count >= 0) record count.
func (l *Log) check(raw []byte, start uint64, count int) (PageHeader, error) {
	h, _, err := DecodePage(raw)
	switch {
	case err != nil:
		return h, err
	case h.Kind != l.kind, h.Epoch > l.epoch, h.Start != start,
		h.Count == 0, int(h.Count) > l.perPage, count >= 0 && int(h.Count) != count:
		return h, ErrPageCorrupt
	}
	return h, nil
}

func mustHeader(raw []byte) PageHeader {
	h, _, _ := DecodePage(raw)
	return h
}

func xorInto(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}

func (l *Log) stripeLock(p uint64) *sync.Mutex {
	mu, _ := l.stripeMu.LoadOrStore(p/stripePages, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

func (l *Log) segName(seg uint64, ext string) string {
	return fmt.Sprintf("%s-%06d.%s", l.name, seg, ext)
}

func (l *Log) file(table *atomic.Pointer[map[uint64]File], seg uint64, ext string) (File, error) {
	if f, ok := (*table.Load())[seg]; ok { // fast path: no lock
		return f, nil
	}
	l.openMu.Lock()
	defer l.openMu.Unlock()
	old := *table.Load()
	if f, ok := old[seg]; ok {
		return f, nil
	}
	f, err := l.fs.Open(l.segName(seg, ext))
	if err != nil {
		return nil, err
	}
	next := make(map[uint64]File, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	next[seg] = f
	table.Store(&next)
	return f, nil
}

func (l *Log) segFile(seg uint64) (File, error) { return l.file(&l.segs, seg, "seg") }
func (l *Log) parFile(seg uint64) (File, error) { return l.file(&l.pars, seg, "par") }

// readAt reads one page at off; bytes past the end of the file read as zero.
func readAt(f File, off int64) ([]byte, error) {
	buf := AlignedBuffer(PageSize)
	n, err := f.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	clear(buf[n:])
	return buf, nil
}

func (l *Log) readRaw(p uint64) ([]byte, error) {
	sp := uint64(l.opts.SegmentPages)
	f, err := l.segFile(p / sp)
	if err != nil {
		return nil, err
	}
	return readAt(f, int64(p%sp)*PageSize)
}

// writeRaw writes page p. mark adds the file to the writer's dirty set; the
// read-path repair passes false and syncs the file itself.
func (l *Log) writeRaw(p uint64, page []byte, mark bool) error {
	sp := uint64(l.opts.SegmentPages)
	f, err := l.segFile(p / sp)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(page, int64(p%sp)*PageSize); err != nil {
		return err
	}
	if mark {
		l.markDirty(f)
	}
	return nil
}

func (l *Log) parityOffset(p uint64) (uint64, int64) {
	sp := uint64(l.opts.SegmentPages)
	return p / sp, int64((p%sp)/stripePages) * PageSize
}

func (l *Log) readParity(p uint64) ([]byte, error) {
	seg, off := l.parityOffset(p)
	f, err := l.parFile(seg)
	if err != nil {
		return nil, err
	}
	return readAt(f, off)
}

func (l *Log) writeParity(p uint64, par []byte) error {
	seg, off := l.parityOffset(p)
	f, err := l.parFile(seg)
	if err != nil {
		return err
	}
	buf := par
	if len(par) != PageSize || !aligned(par) {
		buf = AlignedBuffer(PageSize)
		copy(buf, par)
	}
	if _, err := f.WriteAt(buf, off); err != nil {
		return err
	}
	l.markDirty(f)
	return nil
}

// markDirty records a file for the next Sync. Only the writer goroutine (and
// the single-threaded open) calls it.
func (l *Log) markDirty(f File) { l.dirty[f] = true }

// Close closes the log's files. No other call may run concurrently.
func (l *Log) Close() error {
	var first error
	for _, table := range []*atomic.Pointer[map[uint64]File]{&l.segs, &l.pars} {
		for _, f := range *table.Load() {
			if err := f.Close(); err != nil && first == nil {
				first = err
			}
		}
		table.Store(&map[uint64]File{})
	}
	return first
}
