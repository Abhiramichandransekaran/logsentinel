package algo

import "slices"

// BTree is a counted B+tree: an ordered set that also answers "k-th smallest"
// and "how many keys are below x". Every internal node stores, for each
// child, the number of keys under it, so both queries are one root-to-leaf
// walk.
//
// Why a B-tree and not a binary tree: with a million keys a binary tree is
// about 28 levels deep and every level is a cache miss. With up to 64 keys
// per node the same million keys sit about 4 levels deep, and each node is
// one contiguous block of memory. All operations are O(log K) in the worst
// case (the tree is always balanced), not just on average.
//
// Keys are uint64 and must be distinct; callers that need duplicates pack a
// tie-breaker into the low bits (plain integer compares keep the hot loops fast).
type BTree struct {
	degree int // most entries a node may hold (keys in a leaf, children in an internal node)
	root   *bnode
	n      int
}

// bnode is a leaf when kids is nil. In an internal node keys[i] (i >= 1) is a
// separator: every key under kids[i] is >= keys[i], and every key under
// kids[i-1] is < keys[i]. keys[0] is never used for routing.
type bnode struct {
	keys []uint64
	kids []*bnode
	cnts []int32 // internal nodes: number of keys under kids[i]
}

// NewBTree returns an empty tree with 64 entries per node.
func NewBTree() *BTree {
	return newBTreeDegree(64)
}

// newBTreeDegree is NewBTree with a chosen node size (tests use tiny nodes
// to force deep trees and frequent rebalancing).
func newBTreeDegree(degree int) *BTree {
	if degree < 4 {
		panic("btree: degree must be at least 4")
	}
	return &BTree{degree: degree}
}

// Len is the number of keys stored.
func (t *BTree) Len() int { return t.n }

// Insert adds k. k must not already be present.
func (t *BTree) Insert(k uint64) {
	t.n++
	if t.root == nil {
		t.root = t.newLeaf()
		t.root.keys = append(t.root.keys, k)
		return
	}
	right, sep, split := t.insert(t.root, k)
	if !split {
		return
	}
	left := t.root
	t.root = &bnode{
		keys: []uint64{left.keys[0], sep},
		kids: []*bnode{left, right},
		cnts: []int32{int32(left.size()), int32(right.size())},
	}
}

// Delete removes k and reports whether it was present.
func (t *BTree) Delete(k uint64) bool {
	if t.root == nil || !t.del(t.root, k) {
		return false
	}
	t.n--
	switch {
	case t.root.kids == nil && len(t.root.keys) == 0:
		t.root = nil
	case t.root.kids != nil && len(t.root.kids) == 1:
		t.root = t.root.kids[0]
	}
	return true
}

// Min returns the smallest key.
func (t *BTree) Min() (uint64, bool) {
	if t.root == nil {
		var zero uint64
		return zero, false
	}
	nd := t.root
	for nd.kids != nil {
		nd = nd.kids[0]
	}
	return nd.keys[0], true
}

// Max returns the largest key.
func (t *BTree) Max() (uint64, bool) {
	if t.root == nil {
		var zero uint64
		return zero, false
	}
	nd := t.root
	for nd.kids != nil {
		nd = nd.kids[len(nd.kids)-1]
	}
	return nd.keys[len(nd.keys)-1], true
}

// Kth returns the i-th smallest key (0-based).
func (t *BTree) Kth(i int) (uint64, bool) {
	if i < 0 || i >= t.n {
		var zero uint64
		return zero, false
	}
	nd := t.root
	for nd.kids != nil {
		j := 0
		for i >= int(nd.cnts[j]) {
			i -= int(nd.cnts[j])
			j++
		}
		nd = nd.kids[j]
	}
	return nd.keys[i], true
}

// Rank returns the number of stored keys strictly less than k.
func (t *BTree) Rank(k uint64) int {
	r := 0
	nd := t.root
	for nd != nil && nd.kids != nil {
		j := t.route(nd, k)
		for _, c := range nd.cnts[:j] {
			r += int(c)
		}
		nd = nd.kids[j]
	}
	if nd != nil {
		r += t.lowerBound(nd.keys, k)
	}
	return r
}

func (t *BTree) newLeaf() *bnode {
	return &bnode{keys: make([]uint64, 0, t.degree+1)}
}

func (nd *bnode) size() int {
	if nd.kids == nil {
		return len(nd.keys)
	}
	s := 0
	for _, c := range nd.cnts {
		s += int(c)
	}
	return s
}

func (nd *bnode) entries() int {
	if nd.kids == nil {
		return len(nd.keys)
	}
	return len(nd.kids)
}

// lowerBound is the first index whose key is >= k.
func (t *BTree) lowerBound(keys []uint64, k uint64) int {
	lo, hi := 0, len(keys)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if keys[m] < k {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo
}

// route picks the child of internal node nd that k belongs under: the last i
// whose separator keys[i] <= k, or 0 when there is none.
func (t *BTree) route(nd *bnode, k uint64) int {
	lo, hi := 1, len(nd.keys)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if nd.keys[m] <= k {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo - 1
}

// insert adds k under nd. When nd overflows it splits, and the new right
// half and its separator are returned for the parent to link in.
func (t *BTree) insert(nd *bnode, k uint64) (*bnode, uint64, bool) {
	var zero uint64
	if nd.kids == nil {
		nd.keys = slices.Insert(nd.keys, t.lowerBound(nd.keys, k), k)
		if len(nd.keys) <= t.degree {
			return nil, zero, false
		}
		mid := len(nd.keys) / 2
		right := t.newLeaf()
		right.keys = append(right.keys, nd.keys[mid:]...)
		nd.keys = nd.keys[:mid]
		return right, right.keys[0], true
	}
	j := t.route(nd, k)
	nd.cnts[j]++
	right, sep, split := t.insert(nd.kids[j], k)
	if !split {
		return nil, zero, false
	}
	rs := int32(right.size())
	nd.cnts[j] -= rs
	nd.keys = slices.Insert(nd.keys, j+1, sep)
	nd.kids = slices.Insert(nd.kids, j+1, right)
	nd.cnts = slices.Insert(nd.cnts, j+1, rs)
	if len(nd.kids) <= t.degree {
		return nil, zero, false
	}
	mid := len(nd.kids) / 2
	r := &bnode{
		keys: append(make([]uint64, 0, t.degree+1), nd.keys[mid:]...),
		kids: append(make([]*bnode, 0, t.degree+1), nd.kids[mid:]...),
		cnts: append(make([]int32, 0, t.degree+1), nd.cnts[mid:]...),
	}
	clear(nd.kids[mid:]) // drop references the left half no longer owns
	nd.keys, nd.kids, nd.cnts = nd.keys[:mid], nd.kids[:mid], nd.cnts[:mid]
	return r, r.keys[0], true // keys[mid] was a real separator, so it is valid
}

// del removes k from under nd, rebalancing any child that drops below half full.
func (t *BTree) del(nd *bnode, k uint64) bool {
	if nd.kids == nil {
		i := t.lowerBound(nd.keys, k)
		if i == len(nd.keys) || nd.keys[i] != k {
			return false
		}
		nd.keys = slices.Delete(nd.keys, i, i+1)
		return true
	}
	j := t.route(nd, k)
	if !t.del(nd.kids[j], k) {
		return false
	}
	nd.cnts[j]--
	if nd.kids[j].entries() < t.degree/2 {
		t.rebalance(nd, j)
	}
	return true
}

// rebalance fixes child j of p, which has fallen below half full, by merging
// it with a neighbour or borrowing one entry from it.
func (t *BTree) rebalance(p *bnode, j int) {
	li := j - 1
	if j == 0 {
		li = 0
	}
	ri := li + 1
	if ri >= len(p.kids) {
		return // only child (only possible at the root, which has no minimum)
	}
	L, R := p.kids[li], p.kids[ri]
	leaf := L.kids == nil

	if L.entries()+R.entries() <= t.degree { // merge R into L
		if leaf {
			L.keys = append(L.keys, R.keys...)
		} else {
			R.keys[0] = p.keys[ri] // R's first child gets a real separator
			L.keys = append(L.keys, R.keys...)
			L.kids = append(L.kids, R.kids...)
			L.cnts = append(L.cnts, R.cnts...)
		}
		p.cnts[li] += p.cnts[ri]
		p.keys = slices.Delete(p.keys, ri, ri+1)
		p.kids = slices.Delete(p.kids, ri, ri+1)
		p.cnts = slices.Delete(p.cnts, ri, ri+1)
		return
	}

	if j == li { // L is short: move R's first entry to the end of L
		if leaf {
			L.keys = append(L.keys, R.keys[0])
			R.keys = slices.Delete(R.keys, 0, 1)
			p.cnts[li]++
			p.cnts[ri]--
		} else {
			c := R.cnts[0]
			L.keys = append(L.keys, p.keys[ri])
			L.kids = append(L.kids, R.kids[0])
			L.cnts = append(L.cnts, c)
			R.keys = slices.Delete(R.keys, 0, 1)
			R.kids = slices.Delete(R.kids, 0, 1)
			R.cnts = slices.Delete(R.cnts, 0, 1)
			p.cnts[li] += c
			p.cnts[ri] -= c
		}
		p.keys[ri] = R.keys[0]
		return
	}

	// R is short: move L's last entry to the front of R.
	last := len(L.keys) - 1
	if leaf {
		R.keys = slices.Insert(R.keys, 0, L.keys[last])
		L.keys = L.keys[:last]
		p.cnts[li]--
		p.cnts[ri]++
	} else {
		c := L.cnts[last]
		R.keys[0] = p.keys[ri] // becomes a routing separator at index 1
		R.keys = slices.Insert(R.keys, 0, L.keys[last])
		R.kids = slices.Insert(R.kids, 0, L.kids[last])
		R.cnts = slices.Insert(R.cnts, 0, c)
		L.kids[last] = nil
		L.keys, L.kids, L.cnts = L.keys[:last], L.kids[:last], L.cnts[:last]
		p.cnts[li] -= c
		p.cnts[ri] += c
	}
	p.keys[ri] = R.keys[0]
}
