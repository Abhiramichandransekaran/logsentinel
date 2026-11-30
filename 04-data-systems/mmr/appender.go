package mmr

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// ErrClosed is returned by Append after Close.
var ErrClosed = errors.New("mmr: appender closed")

// AppenderOptions tune an Appender.
type AppenderOptions struct {
	RingSize int // slots in the ring, a power of two; default 16,384
	MaxBatch int // most leaves in one group commit; default RingSize
	// BeforeCommit, if set, runs in the committer before each tree commit with
	// the WAL records of the appends in the batch, in leaf order (one per
	// AppendWith call that passed one). It must make them durable: the tree
	// commit, and so every acknowledgement, happens only after it returns nil.
	BeforeCommit func(first uint64, n int, wal [][]byte) error
}

// AppenderStats count the committer's work.
type AppenderStats struct {
	Commits       uint64 // durable group commits
	Leaves        uint64 // leaves committed through this appender
	LargestCommit int    // most leaves in one commit
}

// An Appender lets any number of goroutines append to a DiskTree at once,
// without a lock on the path:
//
//  1. Reserve: a producer claims leaf indices [first, first+n) with one
//     atomic add on the ticket counter (wait-free: it never retries).
//  2. Write: it hashes each leaf as LeafHash(index, event) in its own
//     goroutine and puts it in ring slot index % RingSize. A slot has an
//     atomic sequence number: free for ticket t when seq == t, ready when
//     seq == t+1. Producers fill different slots in parallel.
//  3. Commit: one committer goroutine takes the run of ready slots that
//     starts at the next uncommitted index (whatever is ready: a group
//     commit), frees the slots for the next lap (seq = t + RingSize), and
//     writes the leaves to the DiskTree in one durable commit.
//  4. Publish: the tree head (size and root) is swapped atomically; readers
//     never lock. Producers whose ranges are now durable are woken.
//
// Waiting uses broadcast channels: an atomic pointer to a channel that is
// closed and replaced whenever slots are freed or a commit lands.
//
// Once an Appender exists, append to the DiskTree only through it.
type Appender struct {
	dt       *DiskTree
	ring     []slot
	mask     uint64
	maxBatch int
	before   func(first uint64, n int, wal [][]byte) error

	ticket atomic.Uint64 // next index to hand out
	durable atomic.Uint64 // leaves committed
	failure atomic.Pointer[error]

	kick      chan struct{} // a slot became ready (capacity 1)
	committed atomic.Pointer[chan struct{}]
	freed     atomic.Pointer[chan struct{}]
	stop      chan struct{}
	stopOnce  sync.Once
	done      chan struct{}

	closed atomic.Bool
	active atomic.Int64 // producers inside Append

	commits, leaves atomic.Uint64
	largest         atomic.Int64
}

type slot struct {
	seq    atomic.Uint64
	leaf   Hash
	wal    []byte // the append's WAL record, on its first slot only
	refLen uint8
	ref    [refRecSize - 1]byte
}

// NewAppender starts the committer for dt. The first leaf appended gets
// index dt.Leaves().
func NewAppender(dt *DiskTree, opts AppenderOptions) (*Appender, error) {
	if opts.RingSize == 0 {
		opts.RingSize = 16384
	}
	if opts.RingSize < 2 || opts.RingSize&(opts.RingSize-1) != 0 {
		return nil, fmt.Errorf("mmr: RingSize %d is not a power of two >= 2", opts.RingSize)
	}
	if opts.MaxBatch <= 0 {
		opts.MaxBatch = opts.RingSize
	}
	a := &Appender{
		dt: dt, ring: make([]slot, opts.RingSize), mask: uint64(opts.RingSize - 1),
		maxBatch: opts.MaxBatch, before: opts.BeforeCommit, kick: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	base := dt.Leaves()
	a.ticket.Store(base)
	a.durable.Store(base)
	for j := uint64(0); j < uint64(opts.RingSize); j++ {
		a.ring[(base+j)&a.mask].seq.Store(base + j) // free for its first ticket
	}
	for _, p := range []*atomic.Pointer[chan struct{}]{&a.committed, &a.freed} {
		ch := make(chan struct{})
		p.Store(&ch)
	}
	go a.commitLoop(base)
	return a, nil
}

func broadcast(p *atomic.Pointer[chan struct{}]) {
	next := make(chan struct{})
	close(*p.Swap(&next))
}

func (a *Appender) err() error {
	if e := a.failure.Load(); e != nil {
		return fmt.Errorf("%w: commit failed: %w", ErrBroken, *e)
	}
	return nil
}

// Append adds events as leaves (refs nil, or one per event, each at most 79
// bytes). Leaf i gets index first+i and hash LeafHash(first+i, events[i]).
// It returns once every leaf is durable. Safe for concurrent use.
func (a *Appender) Append(events, refs [][]byte) (first uint64, err error) {
	return a.AppendWith(events, refs, nil)
}

// AppendWith is Append plus a WAL record: wal(first) is called once the range
// is reserved, and its result reaches BeforeCommit ahead of the leaves.
func (a *Appender) AppendWith(events, refs [][]byte, wal func(first uint64) []byte) (first uint64, err error) {
	if refs != nil && len(refs) != len(events) {
		return 0, fmt.Errorf("mmr: %d refs for %d events", len(refs), len(events))
	}
	for _, r := range refs {
		if len(r) > refRecSize-1 {
			return 0, ErrRefTooLong
		}
	}
	a.active.Add(1)
	defer a.active.Add(-1)
	if a.closed.Load() {
		return 0, ErrClosed
	}
	if err := a.err(); err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return a.durable.Load(), nil
	}

	n := uint64(len(events))
	first = a.ticket.Add(n) - n
	var rec []byte
	if wal != nil {
		rec = wal(first)
	}
	for i, ev := range events {
		t := first + uint64(i)
		leaf := LeafHash(t, ev) // hashed in parallel, by the producer
		s := &a.ring[t&a.mask]
		if s.seq.Load() != t {
			// The ring is full: let the committer drain what is ready
			// (possibly our own earlier slots) before we wait for space.
			a.kickCommitter()
			if err := a.waitFor(&a.freed, func() bool { return s.seq.Load() == t }); err != nil {
				return 0, err
			}
		}
		s.leaf = leaf
		s.wal = nil
		if i == 0 {
			s.wal = rec
		}
		s.refLen = 0
		if refs != nil {
			s.refLen = uint8(copy(s.ref[:], refs[i]))
		}
		s.seq.Store(t + 1) // ready
	}
	// One kick per append, after its last slot: commits then hold whole
	// appends instead of splitting one across two commits.
	a.kickCommitter()
	end := first + n
	if err := a.waitFor(&a.committed, func() bool { return a.durable.Load() >= end }); err != nil {
		return 0, err
	}
	return first, nil
}

func (a *Appender) kickCommitter() {
	select {
	case a.kick <- struct{}{}:
	default: // the committer already has a pending kick
	}
}

// waitFor blocks until cond holds, waking on broadcasts from ch. It spins
// briefly first, since a slot is usually freed within microseconds.
func (a *Appender) waitFor(ch *atomic.Pointer[chan struct{}], cond func() bool) error {
	for i := 0; i < 32; i++ {
		if cond() {
			return nil
		}
		runtime.Gosched()
	}
	for {
		wake := *ch.Load() // take the channel before checking, so no wake-up is missed
		if cond() {
			return nil
		}
		if err := a.err(); err != nil {
			return err
		}
		<-wake
	}
}

// commitLoop is the single committer.
func (a *Appender) commitLoop(next uint64) {
	defer close(a.done)
	leaves := make([]Hash, 0, a.maxBatch)
	refs := make([][]byte, 0, a.maxBatch)
	refBuf := make([]byte, 0, a.maxBatch*(refRecSize-1))
	var wals [][]byte
	for {
		leaves, refs, refBuf, wals = leaves[:0], refs[:0], refBuf[:0], wals[:0]
		for len(leaves) < a.maxBatch {
			t := next + uint64(len(leaves))
			s := &a.ring[t&a.mask]
			if s.seq.Load() != t+1 {
				break
			}
			leaves = append(leaves, s.leaf)
			if s.wal != nil {
				wals = append(wals, s.wal)
				s.wal = nil
			}
			start := len(refBuf)
			refBuf = append(refBuf, s.ref[:s.refLen]...)
			refs = append(refs, refBuf[start:len(refBuf):len(refBuf)])
		}
		if len(leaves) == 0 {
			select {
			case <-a.kick:
				continue
			case <-a.stop:
				return
			}
		}
		// The batch is copied out: give the slots to the next lap now, so
		// producers keep filling the ring while this commit hits the disk.
		for k := range leaves {
			t := next + uint64(k)
			a.ring[t&a.mask].seq.Store(t + uint64(len(a.ring)))
		}
		broadcast(&a.freed)

		var err error
		if a.before != nil {
			err = a.before(next, len(leaves), wals)
		}
		if err == nil {
			err = a.dt.Append(leaves, refs)
		}
		if err != nil {
			a.failure.Store(&err)
			broadcast(&a.committed)
			broadcast(&a.freed)
			return
		}
		next += uint64(len(leaves))
		a.durable.Store(next)
		a.commits.Add(1)
		a.leaves.Add(uint64(len(leaves)))
		if int64(len(leaves)) > a.largest.Load() {
			a.largest.Store(int64(len(leaves))) // committer is the only writer
		}
		broadcast(&a.committed)
	}
}

// Close stops accepting appends, waits until every producer already inside
// Append has finished (its range committed, or the appender failed), then
// stops the committer. It returns the commit failure, if there was one.
// A producer counts itself active before it checks for Close, so Close
// cannot miss one that reserved a range at the same moment.
func (a *Appender) Close() error {
	a.closed.Store(true)
	for a.active.Load() != 0 {
		wake := *a.committed.Load()
		if a.active.Load() == 0 {
			break
		}
		select {
		case <-wake:
		case <-time.After(time.Millisecond): // a producer may leave without a commit (ErrClosed path)
		}
	}
	a.stopOnce.Do(func() { close(a.stop) })
	<-a.done
	return a.err()
}

// Stats reports the committer's work so far.
func (a *Appender) Stats() AppenderStats {
	return AppenderStats{Commits: a.commits.Load(), Leaves: a.leaves.Load(), LargestCommit: int(a.largest.Load())}
}
