package mmr

import (
	"errors"
	"math/bits"
)

// ErrRange means an index or tree size beyond what the log holds.
var ErrRange = errors.New("mmr: index or size out of range")

// MMR node numbering (post-order, 0-based). Leaves and the inner nodes of
// complete ("perfect") subtrees are stored in the order they are created:
//
//	height 2:          6
//	                 /   \
//	height 1:      2       5
//	              / \     / \
//	height 0:    0   1   3   4   7  ...
//
// Appending a leaf adds it, then one parent for every subtree it completes.
// A node, once written, never changes: that is what makes the proofs for
// any earlier tree size still work later.

// LeafPos is the node position of leaf i: 2i minus the number of 1 bits in i.
func LeafPos(i uint64) uint64 { return 2*i - uint64(bits.OnesCount64(i)) }

// NodeCount is how many nodes a log of n leaves stores.
func NodeCount(n uint64) uint64 { return 2*n - uint64(bits.OnesCount64(n)) }

// perfectRoot is the position of the root of the perfect subtree of height h
// whose leaves start at off (off must be a multiple of 2^h). Its last leaf's
// parents are written right after that leaf, one per height.
func perfectRoot(off uint64, h uint8) uint64 {
	return LeafPos(off+1<<h-1) + uint64(h)
}

// NodeReader is read access to a stored MMR. Leaves is the number of leaves
// committed; Node returns the node at a position below NodeCount(Leaves()).
type NodeReader interface {
	Node(pos uint64) (Hash, error)
	Leaves() uint64
}

// MemTree is an MMR kept in memory. It is not safe for concurrent use.
type MemTree struct {
	nodes  []Hash
	leaves uint64
}

// NewMemTree returns an empty in-memory tree.
func NewMemTree() *MemTree { return &MemTree{} }

// AppendLeaf adds a leaf hash and returns its leaf index.
func (t *MemTree) AppendLeaf(h Hash) uint64 {
	idx := t.leaves
	t.nodes = append(t.nodes, h)
	cur := h
	// One merge per trailing 1 bit of the new leaf's index: leaf 1 completes
	// a pair, leaf 3 completes a pair and a quad, and so on.
	for height := uint8(1); idx&1 == 1; height++ {
		left := t.nodes[len(t.nodes)-1-(1<<height-1)]
		cur = NodeHash(height, left, cur)
		t.nodes = append(t.nodes, cur)
		idx >>= 1
	}
	t.leaves++
	return t.leaves - 1
}

// Node returns the node at pos.
func (t *MemTree) Node(pos uint64) (Hash, error) {
	if pos >= uint64(len(t.nodes)) {
		return Hash{}, ErrRange
	}
	return t.nodes[pos], nil
}

// Leaves is the number of leaves appended.
func (t *MemTree) Leaves() uint64 { return t.leaves }

// peak is one perfect subtree of a log of some size.
type peak struct {
	off    uint64 // first leaf
	height uint8
}

// peaks lists the perfect subtrees of a log of n leaves, largest first.
func peaks(n uint64) []peak {
	var ps []peak
	var off uint64
	for h := 63; h >= 0; h-- {
		if n&(1<<h) != 0 {
			ps = append(ps, peak{off, uint8(h)})
			off += 1 << h
		}
	}
	return ps
}

// Root is the root hash of the log's first size leaves. The peaks are joined
// right to left, which gives exactly RFC 9162's tree shape: the left child is
// always the largest perfect subtree.
func Root(r NodeReader, size uint64) (Hash, error) {
	if size > r.Leaves() {
		return Hash{}, ErrRange
	}
	if size == 0 {
		return EmptyRoot(), nil
	}
	ps := peaks(size)
	last := ps[len(ps)-1]
	acc, err := r.Node(perfectRoot(last.off, last.height))
	if err != nil {
		return Hash{}, err
	}
	covered := uint64(1) << last.height
	for i := len(ps) - 2; i >= 0; i-- {
		p := ps[i]
		h, err := r.Node(perfectRoot(p.off, p.height))
		if err != nil {
			return Hash{}, err
		}
		covered += 1 << p.height
		acc = NodeHash(heightFor(covered), h, acc)
	}
	return acc, nil
}
