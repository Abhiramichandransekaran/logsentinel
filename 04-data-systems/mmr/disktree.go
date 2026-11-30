package mmr

import (
	"errors"
	"fmt"
	"sync/atomic"

	"mmr/pagestore"
)

var (
	// ErrRootMismatch means the stored nodes do not hash up to the committed
	// root: a node was changed and its page CRC recomputed (forgery, not rot).
	ErrRootMismatch = errors.New("mmr: stored nodes do not match the committed root")
	// ErrRefTooLong means a leaf reference longer than 79 bytes.
	ErrRefTooLong = errors.New("mmr: leaf reference longer than 79 bytes")
	// ErrBroken means an earlier write failed; reopen the tree to recover.
	ErrBroken = errors.New("mmr: an earlier write failed; reopen to recover")
)

const (
	nodeRecSize = 32
	refRecSize  = 80 // 1 length byte + up to 79 bytes
)

// DiskOptions configure a DiskTree.
type DiskOptions struct {
	Pages pagestore.Options
}

// RecoveryReport says what opening the tree found and fixed.
type RecoveryReport struct {
	Epoch  uint32
	Leaves uint64
	Nodes  pagestore.LogReport
	Refs   pagestore.LogReport
}

// DiskTree is an MMR stored in a pagestore: one log of 32-byte nodes (in MMR
// position order) and one log of leaf references (what each leaf points
// at, e.g. a stream and sequence number), committed together through the
// superblock.
//
// Append is for one goroutine at a time (milestone 3 adds the lock-free
// front end); Node, Leaves, Root and LeafRef may be called concurrently with
// it and see only committed data.
type DiskTree struct {
	fs     pagestore.FS
	opts   DiskOptions
	epoch  uint32
	sb     pagestore.Superblock
	nodes  *pagestore.Log
	refs   *pagestore.Log
	peaks  []peakHash // writer only
	failed error      // writer only

	head atomic.Pointer[Head] // size and root of the last commit, swapped as one
}

// Head is a committed tree size and its root. Readers get both from one
// atomic load, so they never pair a size with another commit's root.
type Head struct {
	Size uint64
	Root Hash
}

type peakHash struct {
	hash   Hash
	height uint8
}

// OpenDiskTree opens (or creates) the tree stored in fs. It recovers the
// pages (torn tail discarded, bit rot repaired from parity), then re-hashes
// every inner node from its children and checks the result against the
// committed root, so a page that was rewritten with a valid CRC is caught.
func OpenDiskTree(fs pagestore.FS, opts DiskOptions) (*DiskTree, RecoveryReport, error) {
	sb, _, err := pagestore.ReadSuperblock(fs)
	if err != nil {
		return nil, RecoveryReport{}, err
	}
	t := &DiskTree{fs: fs, opts: opts, epoch: sb.Epoch + 1, sb: sb}
	rep := RecoveryReport{Epoch: t.epoch, Leaves: sb.Leaves}
	if sb.NodeRecords != NodeCount(sb.Leaves) || sb.RefRecords != sb.Leaves {
		return nil, rep, fmt.Errorf("mmr: superblock counts inconsistent: %d leaves, %d nodes, %d refs", sb.Leaves, sb.NodeRecords, sb.RefRecords)
	}
	if t.nodes, rep.Nodes, err = pagestore.OpenLog(fs, "nodes", pagestore.KindNode, nodeRecSize, sb.NodePages, sb.NodeRecords, t.epoch, opts.Pages); err != nil {
		return nil, rep, err
	}
	if t.refs, rep.Refs, err = pagestore.OpenLog(fs, "refs", pagestore.KindRef, refRecSize, sb.RefPages, sb.RefRecords, t.epoch, opts.Pages); err != nil {
		t.nodes.Close()
		return nil, rep, err
	}
	t.head.Store(&Head{Size: 0, Root: EmptyRoot()})
	if err := t.verifyAndLoadPeaks(); err != nil {
		t.Close()
		return nil, rep, err
	}
	root := t.bag(t.peaks)
	if root != Hash(sb.Root) && sb.Leaves > 0 {
		t.Close()
		return nil, rep, fmt.Errorf("%w: recomputed root %v, committed %x", ErrRootMismatch, root, sb.Root)
	}
	t.head.Store(&Head{Size: sb.Leaves, Root: root})
	return t, rep, nil
}

// verifyAndLoadPeaks walks the node log in order, checking each inner node
// against the hash of its two children, and leaves the final peaks in t.peaks.
func (t *DiskTree) verifyAndLoadPeaks() error {
	var stack []peakHash
	var pos uint64
	for i := uint64(0); i < t.sb.Leaves; i++ {
		cur, err := t.Node(pos)
		if err != nil {
			return fmt.Errorf("mmr: reading node %d: %w", pos, err)
		}
		pos++
		var height uint8
		for idx := i; idx&1 == 1; idx >>= 1 {
			left := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stored, err := t.Node(pos)
			if err != nil {
				return fmt.Errorf("mmr: reading node %d: %w", pos, err)
			}
			height++
			if want := NodeHash(height, left.hash, cur); stored != want {
				return fmt.Errorf("%w: node %d (height %d) is not the hash of its children", ErrRootMismatch, pos, height)
			}
			cur = stored
			pos++
		}
		stack = append(stack, peakHash{cur, height})
	}
	t.peaks = stack
	return nil
}

// bag joins peaks right to left into the RFC 9162-shaped root.
func (t *DiskTree) bag(peaks []peakHash) Hash {
	if len(peaks) == 0 {
		return EmptyRoot()
	}
	last := peaks[len(peaks)-1]
	acc, covered := last.hash, uint64(1)<<last.height
	for i := len(peaks) - 2; i >= 0; i-- {
		covered += 1 << peaks[i].height
		acc = NodeHash(heightFor(covered), peaks[i].hash, acc)
	}
	return acc
}

// Append adds leaves (with optional references, each at most 79 bytes) and
// commits them: node and reference pages are written and synced, then the
// superblock. The leaves are durable and visible when Append returns nil.
// After a failed write the tree refuses further appends (ErrBroken) until
// it is reopened, which recovers to the last commit.
func (t *DiskTree) Append(leaves []Hash, refs [][]byte) error {
	if t.failed != nil {
		return fmt.Errorf("%w: %v", ErrBroken, t.failed)
	}
	if refs != nil && len(refs) != len(leaves) {
		return fmt.Errorf("mmr: %d refs for %d leaves", len(refs), len(leaves))
	}
	for _, r := range refs {
		if len(r) > refRecSize-1 {
			return ErrRefTooLong
		}
	}
	if len(leaves) == 0 {
		return nil
	}
	peaks := append([]peakHash(nil), t.peaks...)
	nodeRecs := make([][]byte, 0, 2*len(leaves))
	refRecs := make([][]byte, len(leaves))
	idx := t.Head().Size
	for k, leaf := range leaves {
		cur := leaf
		nodeRecs = append(nodeRecs, append([]byte(nil), cur[:]...))
		var height uint8
		for i := idx; i&1 == 1; i >>= 1 {
			left := peaks[len(peaks)-1]
			peaks = peaks[:len(peaks)-1]
			height++
			cur = NodeHash(height, left.hash, cur)
			nodeRecs = append(nodeRecs, append([]byte(nil), cur[:]...))
		}
		peaks = append(peaks, peakHash{cur, height})
		rec := make([]byte, refRecSize)
		if refs != nil {
			rec[0] = byte(len(refs[k]))
			copy(rec[1:], refs[k])
		}
		refRecs[k] = rec
		idx++
	}
	root := t.bag(peaks)
	if err := t.commit(nodeRecs, refRecs, idx, root); err != nil {
		t.failed = err
		return err
	}
	t.peaks = peaks
	t.head.Store(&Head{Size: idx, Root: root}) // after both logs are published
	return nil
}

func (t *DiskTree) commit(nodeRecs, refRecs [][]byte, leaves uint64, root Hash) error {
	if err := t.nodes.Append(nodeRecs); err != nil {
		return err
	}
	if err := t.refs.Append(refRecs); err != nil {
		return err
	}
	if err := t.nodes.Sync(); err != nil {
		return err
	}
	if err := t.refs.Sync(); err != nil {
		return err
	}
	np, nr := t.nodes.Pending()
	rp, rr := t.refs.Pending()
	sb := pagestore.Superblock{Commit: t.sb.Commit + 1, Epoch: t.epoch, Leaves: leaves,
		NodePages: np, NodeRecords: nr, RefPages: rp, RefRecords: rr, Root: root}
	if err := pagestore.WriteSuperblock(t.fs, sb); err != nil {
		return err
	}
	t.sb = sb
	t.nodes.Publish()
	t.refs.Publish()
	return nil
}

// Node returns the committed node at MMR position pos.
func (t *DiskTree) Node(pos uint64) (Hash, error) {
	rec, err := t.nodes.Record(pos)
	if err != nil {
		if errors.Is(err, pagestore.ErrRange) {
			return Hash{}, ErrRange
		}
		return Hash{}, err
	}
	return Hash(rec), nil
}

// Leaves is the number of committed leaves.
func (t *DiskTree) Leaves() uint64 { return t.head.Load().Size }

// Root is the root of the committed tree.
func (t *DiskTree) Root() Hash { return t.head.Load().Root }

// Head is the size and root of the last commit, read together.
func (t *DiskTree) Head() Head { return *t.head.Load() }

// LeafRef returns the reference stored with leaf i.
func (t *DiskTree) LeafRef(i uint64) ([]byte, error) {
	if i >= t.Leaves() {
		return nil, ErrRange
	}
	rec, err := t.refs.Record(i)
	if err != nil {
		return nil, err
	}
	n := int(rec[0])
	if n > refRecSize-1 {
		return nil, fmt.Errorf("mmr: leaf %d: reference length %d", i, n)
	}
	return rec[1 : 1+n], nil
}

// Repairs is the number of pages rebuilt from parity by reads since open.
func (t *DiskTree) Repairs() int64 { return t.nodes.Repairs() + t.refs.Repairs() }

// Close closes the files.
func (t *DiskTree) Close() error {
	var first error
	for _, l := range []*pagestore.Log{t.nodes, t.refs} {
		if l == nil {
			continue
		}
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
