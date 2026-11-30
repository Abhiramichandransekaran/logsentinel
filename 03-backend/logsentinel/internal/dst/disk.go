package dst

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand/v2"
	"strings"
	"time"

	"mmr"
	"mmr/pagestore"
)

// Fault class 1: torn disk writes and bit rot.
//
// The log node's commit protocol (internal/store): a batch's write-ahead
// record is written and fsynced first (the appender's BeforeCommit), then
// the leaves are committed to the tree, then the client is acknowledged.
// Here the WAL and the tree live on one simulated disk. Power is cut at a
// random write during a commit (unsynced sectors kept, lost or torn at 512
// bytes); on restart a torn WAL tail is truncated, and WAL records the tree
// does not have yet are re-appended (store.recoverWAL's rule). Then random
// bits rot in sealed historical pages and parity repairs them on read.

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

type simLog struct {
	fs      *pagestore.MemFS
	dt      *mmr.DiskTree
	wal     pagestore.File
	walSize int64
	opts    mmr.DiskOptions
	walRecs int // records found at recovery
	tornWAL int64
}

// WAL record: u32 length | u32 CRC32C(payload) | payload; payload = u64 first,
// u32 count, then count x (u32 length | event bytes).
func encodeRec(first uint64, evs [][]byte) []byte {
	p := binary.BigEndian.AppendUint64(nil, first)
	p = binary.BigEndian.AppendUint32(p, uint32(len(evs)))
	for _, e := range evs {
		p = binary.BigEndian.AppendUint32(p, uint32(len(e)))
		p = append(p, e...)
	}
	rec := binary.BigEndian.AppendUint32(nil, uint32(len(p)))
	rec = binary.BigEndian.AppendUint32(rec, crc32.Checksum(p, castagnoli))
	return append(rec, p...)
}

func openSimLog(fs *pagestore.MemFS, opts mmr.DiskOptions) (*simLog, error) {
	l := &simLog{fs: fs, opts: opts}
	var err error
	if l.dt, _, err = mmr.OpenDiskTree(fs, opts); err != nil {
		return nil, err
	}
	if l.wal, err = fs.Open("wal.log"); err != nil {
		return nil, err
	}
	size, _ := l.wal.Size()
	// Scan the WAL; the first record that is short or fails its CRC is the
	// torn tail of a commit that was never acknowledged: truncate it.
	var off int64
	for off+8 <= size {
		hdr := make([]byte, 8)
		if _, err := l.wal.ReadAt(hdr, off); err != nil {
			break
		}
		n := int64(binary.BigEndian.Uint32(hdr))
		if n < 12 || off+8+n > size {
			break
		}
		p := make([]byte, n)
		if _, err := l.wal.ReadAt(p, off+8); err != nil || crc32.Checksum(p, castagnoli) != binary.BigEndian.Uint32(hdr[4:]) {
			break
		}
		first := binary.BigEndian.Uint64(p)
		cnt := int(binary.BigEndian.Uint32(p[8:]))
		var evs [][]byte
		q := p[12:]
		for i := 0; i < cnt; i++ {
			k := int(binary.BigEndian.Uint32(q))
			evs, q = append(evs, q[4:4+k]), q[4+k:]
		}
		if end := first + uint64(cnt); end > l.dt.Leaves() {
			if first != l.dt.Leaves() {
				return nil, fmt.Errorf("WAL record [%d,%d) does not continue the tree at %d", first, end, l.dt.Leaves())
			}
			leaves := make([]mmr.Hash, cnt)
			for i, e := range evs {
				leaves[i] = mmr.LeafHash(first+uint64(i), e)
			}
			if err := l.dt.Append(leaves, nil); err != nil {
				return nil, err
			}
		}
		l.walRecs++
		off += 8 + n
	}
	if off < size {
		l.tornWAL = size - off
		if err := l.wal.Truncate(off); err != nil {
			return nil, err
		}
		if err := l.wal.Sync(); err != nil {
			return nil, err
		}
	}
	l.walSize = off
	return l, nil
}

func (l *simLog) walCommit(_ uint64, _ int, recs [][]byte) error {
	for _, r := range recs {
		if _, err := l.wal.WriteAt(r, l.walSize); err != nil {
			return err
		}
		l.walSize += int64(len(r))
	}
	return l.wal.Sync()
}

// ingest returns once the batch is acknowledged (durable in WAL and tree).
// It runs the appender's commit protocol on the simulation's single thread
// (BeforeCommit = the WAL write and fsync, then the tree commit): the
// appender's own committer goroutine would make commit boundaries depend on
// thread timing, and its concurrency is covered by the Module I -race tests.
func (l *simLog) ingest(evs [][]byte) (uint64, error) {
	first := l.dt.Leaves()
	if err := l.walCommit(first, len(evs), [][]byte{encodeRec(first, evs)}); err != nil {
		return 0, err
	}
	leaves := make([]mmr.Hash, len(evs))
	for i, e := range evs {
		leaves[i] = mmr.LeafHash(first+uint64(i), e)
	}
	return first, l.dt.Append(leaves, nil)
}

func (l *simLog) close() { _ = l.dt.Close() }

// DiskResult is one seed's outcome.
type DiskResult struct {
	Seed          uint64
	Acked         int // events acknowledged before the power cut
	Inflight      int // events of the batch cut mid-commit
	InflightKept  bool
	TornWALBytes  int64
	PagesDamaged  int
	Repaired      int64
	Scrubbed      int
	SlowestRepair time.Duration
	AckedLost     int
	Digest        string
	Err           error
}

// RunDisk runs fault class 1 for one seed.
func RunDisk(seed uint64) (r DiskResult) {
	r.Seed = seed
	s := NewSim(seed, 61)
	rng := s.Rng
	opts := mmr.DiskOptions{Pages: pagestore.Options{SegmentPages: 32, CachePages: 2}}
	fs := pagestore.NewMemFS()
	l, err := openSimLog(fs, opts)
	if err != nil {
		r.Err = err
		return r
	}
	var acked [][]byte // event bytes in leaf order
	mkBatch := func() [][]byte {
		evs := make([][]byte, 1+rng.IntN(200))
		for i := range evs {
			evs[i] = []byte(fmt.Sprintf("stream-%d|%d|%x", rng.IntN(4), len(acked)+i, rng.Uint64()))
		}
		return evs
	}
	for k := 3 + rng.IntN(8); k > 0; k-- { // history: sealed pages
		evs := mkBatch()
		if _, err := l.ingest(evs); err != nil {
			r.Err = err
			return r
		}
		acked = append(acked, evs...)
	}
	fs.CrashAfter(rng.IntN(30)) // power cut during one of the next commits
	var inflight [][]byte
	for k := 0; k < 30; k++ {
		evs := mkBatch()
		if _, err := l.ingest(evs); err != nil {
			if !errors.Is(err, pagestore.ErrCrashed) {
				r.Err = fmt.Errorf("unexpected error: %w", err)
				return r
			}
			inflight = evs
			break
		}
		acked = append(acked, evs...)
	}
	fs.Crash(rng)
	s.Tracef("crash acked=%d inflight=%d", len(acked), len(inflight))
	r.Acked, r.Inflight = len(acked), len(inflight)

	// Restart: recovery must keep every acknowledged event, and the cut batch
	// entirely or not at all.
	if l, err = openSimLog(fs, opts); err != nil {
		r.Err = fmt.Errorf("recovery: %w", err)
		return r
	}
	r.TornWALBytes = l.tornWAL
	switch got := int(l.dt.Leaves()); {
	case got == len(acked):
	case inflight != nil && got == len(acked)+len(inflight):
		r.InflightKept = true
		acked = append(acked, inflight...)
	default:
		r.Err = fmt.Errorf("after recovery the tree has %d leaves; acknowledged %d, cut batch %d", got, len(acked), len(inflight))
		return r
	}
	mem := mmr.NewMemTree()
	for i, e := range acked {
		want := mmr.LeafHash(uint64(i), e)
		mem.AppendLeaf(want)
		if got, err := l.dt.Node(mmr.LeafPos(uint64(i))); err != nil || got != want {
			r.AckedLost++
		}
	}
	if r.AckedLost > 0 {
		r.Err = fmt.Errorf("%d acknowledged events lost", r.AckedLost)
		return r
	}
	if root, _ := mmr.Root(mem, mem.Leaves()); root != l.dt.Root() {
		r.Err = errors.New("root differs from the acknowledged history")
		return r
	}
	// The node keeps working after recovery.
	evs := mkBatch()
	if _, err := l.ingest(evs); err != nil {
		r.Err = fmt.Errorf("ingest after recovery: %w", err)
		return r
	}
	for _, e := range evs {
		mem.AppendLeaf(mmr.LeafHash(mem.Leaves(), e))
	}
	l.close()

	// Bit rot in sealed historical pages (at most one page per 16-page parity
	// stripe) while the node is up, then every node is read back: parity repairs
	// on the read path, without stopping reads.
	l, err = openSimLogNoScrub(fs, opts)
	if err != nil {
		r.Err = fmt.Errorf("reopen: %w", err)
		return r
	}
	r.PagesDamaged = rot(fs, rng) // while the node is up and serving reads
	for pos := uint64(0); pos < mmr.NodeCount(mem.Leaves()); pos++ {
		before := l.dt.Repairs()
		start := time.Now()
		got, err := l.dt.Node(pos)
		if d := time.Since(start); l.dt.Repairs() > before && d > r.SlowestRepair {
			r.SlowestRepair = d
		}
		want, _ := mem.Node(pos)
		if err != nil || got != want {
			r.Err = fmt.Errorf("node %d after bit rot: %v", pos, err)
			return r
		}
	}
	for i := uint64(0); i < mem.Leaves(); i++ { // the leaf-reference pages too
		before := l.dt.Repairs()
		start := time.Now()
		if _, err := l.dt.LeafRef(i); err != nil {
			r.Err = fmt.Errorf("leaf ref %d after bit rot: %v", i, err)
			return r
		}
		if d := time.Since(start); l.dt.Repairs() > before && d > r.SlowestRepair {
			r.SlowestRepair = d
		}
	}
	r.Repaired = l.dt.Repairs()
	if root, _ := mmr.Root(l.dt, mem.Leaves()); root != l.dt.Root() {
		r.Err = errors.New("root changed after repair")
	}
	l.close()
	// A restart scrubs what no read touched (rotted parity pages).
	dt, rep, err := mmr.OpenDiskTree(fs, opts)
	if err != nil {
		r.Err = fmt.Errorf("scrub: %w", err)
		return r
	}
	r.Scrubbed = rep.Nodes.Repaired + rep.Refs.Repaired + rep.Nodes.ParityRewritten + rep.Refs.ParityRewritten
	_ = dt.Close()
	if int(r.Repaired)+r.Scrubbed != r.PagesDamaged {
		r.Err = fmt.Errorf("%d pages rotted but %d repaired on read + %d at scrub", r.PagesDamaged, r.Repaired, r.Scrubbed)
		return r
	}
	s.Tracef("done leaves=%d damaged=%d repaired=%d", mem.Leaves(), r.PagesDamaged, r.Repaired)
	r.Digest = s.Digest()
	return r
}

// openSimLogNoScrub opens the tree without the WAL (read-path repair test).
func openSimLogNoScrub(fs *pagestore.MemFS, opts mmr.DiskOptions) (*simLog, error) {
	dt, _, err := mmr.OpenDiskTree(fs, opts)
	if err != nil {
		return nil, err
	}
	return &simLog{fs: fs, dt: dt, opts: opts}, nil
}

// rot flips one random bit in about half of the 16-page stripes of the
// sealed segment files (a data page or the stripe's parity page).
func rot(fs *pagestore.MemFS, rng *rand.Rand) int {
	damaged := 0
	for _, name := range fs.Files() {
		if !strings.HasSuffix(name, ".seg") {
			continue
		}
		f, _ := fs.Open(name)
		size, _ := f.Size()
		par := strings.TrimSuffix(name, ".seg") + ".par"
		pages := size / pagestore.PageSize
		for s := int64(0); s*16 < pages; s++ {
			if rng.IntN(2) == 0 {
				continue
			}
			n := min(16, pages-s*16)
			target, off := name, (s*16+rng.Int64N(n))*pagestore.PageSize
			if rng.Int64N(n+1) == n {
				target, off = par, s*pagestore.PageSize
			}
			fs.FlipBit(target, off+rng.Int64N(pagestore.PageSize), uint(rng.IntN(8)))
			damaged++
		}
	}
	return damaged
}
