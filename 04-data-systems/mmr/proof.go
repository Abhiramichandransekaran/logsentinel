package mmr

import (
	"errors"
	"math/bits"
)

// ErrInvalidProof means a proof does not verify against the given root(s).
var ErrInvalidProof = errors.New("mmr: proof does not verify")

// Proofs follow RFC 9162 section 2.1. For a range of n > 1 leaves, the split
// point k is the largest power of two below n: the left part [0, k) is a
// perfect subtree and the right part [k, n) is the rest. Every perfect part
// that appears is aligned, so it is one stored MMR node; every other part is
// a suffix [lo, n) of the tree, built by joining stored peaks.

// splitPoint is RFC 9162's k: the largest power of two strictly below n (n > 1).
func splitPoint(n uint64) uint64 { return 1 << (bits.Len64(n-1) - 1) }

// subtree computes hashes of RFC 9162 subtrees of the tree of size n,
// remembering the non-perfect suffixes so each is built only once per proof.
type subtree struct {
	r    NodeReader
	n    uint64
	memo map[uint64]Hash // suffix [lo, n) -> hash
}

func (s *subtree) hash(lo, hi uint64) (Hash, error) {
	size := hi - lo
	if size&(size-1) == 0 && lo%size == 0 { // perfect and aligned: one stored node
		return s.r.Node(perfectRoot(lo, uint8(bits.TrailingZeros64(size))))
	}
	if hi == s.n {
		if h, ok := s.memo[lo]; ok {
			return h, nil
		}
	}
	k := splitPoint(size)
	left, err := s.hash(lo, lo+k)
	if err != nil {
		return Hash{}, err
	}
	right, err := s.hash(lo+k, hi)
	if err != nil {
		return Hash{}, err
	}
	h := NodeHash(heightFor(size), left, right)
	if hi == s.n {
		if s.memo == nil {
			s.memo = map[uint64]Hash{}
		}
		s.memo[lo] = h
	}
	return h, nil
}

// InclusionProof returns the audit path proving that leaf index is part of
// the tree of the first size leaves (RFC 9162 PATH: deepest sibling first).
// It reads O(log size) nodes.
func InclusionProof(r NodeReader, index, size uint64) ([]Hash, error) {
	if size == 0 || index >= size || size > r.Leaves() {
		return nil, ErrRange
	}
	s := &subtree{r: r, n: size}
	var top []Hash // siblings from the top of the tree down
	for lo, hi := uint64(0), size; hi-lo > 1; {
		k := splitPoint(hi - lo)
		var sib Hash
		var err error
		if index < lo+k {
			sib, err = s.hash(lo+k, hi)
			hi = lo + k
		} else {
			sib, err = s.hash(lo, lo+k)
			lo += k
		}
		if err != nil {
			return nil, err
		}
		top = append(top, sib)
	}
	for i, j := 0, len(top)-1; i < j; i, j = i+1, j-1 {
		top[i], top[j] = top[j], top[i]
	}
	return top, nil
}

// ConsistencyProof proves that the tree of the first m leaves is a prefix of
// the tree of the first n leaves (RFC 9162 PROOF(m, D[n])). An auditor who
// saved the root at size m uses it to check that the log only grew: a server
// that rewrote or forked history cannot produce a valid proof. It reads
// O(log n) nodes.
func ConsistencyProof(r NodeReader, m, n uint64) ([]Hash, error) {
	if m == 0 || m > n || n > r.Leaves() {
		return nil, ErrRange
	}
	s := &subtree{r: r, n: n}
	proof := []Hash{}
	// subproof is SUBPROOF(m, D[lo:hi], b); the old tree covers [lo, lo+m).
	var subproof func(m, lo, hi uint64, b bool) error
	subproof = func(m, lo, hi uint64, b bool) error {
		size := hi - lo
		if m == size {
			if b {
				return nil // the old root itself: the verifier already has it
			}
			h, err := s.hash(lo, hi)
			proof = append(proof, h)
			return err
		}
		k := splitPoint(size)
		var sib Hash
		var err error
		if m <= k {
			if err = subproof(m, lo, lo+k, b); err != nil {
				return err
			}
			sib, err = s.hash(lo+k, hi)
		} else {
			if err = subproof(m-k, lo+k, hi, false); err != nil {
				return err
			}
			sib, err = s.hash(lo, lo+k)
		}
		proof = append(proof, sib)
		return err
	}
	if err := subproof(m, 0, n, true); err != nil {
		return nil, err
	}
	return proof, nil
}

// VerifyConsistency checks that rootM (the root at size m) and rootN (the root
// at size n) belong to one append-only log. It needs no access to the log.
//
// It rebuilds both roots from the proof, walking down from the top (the last
// element is the top-level sibling): where the old tree is entirely in the
// left half, only the new root grows; where it reaches into the right half,
// both roots share the left sibling.
func VerifyConsistency(m, n uint64, rootM, rootN Hash, proof []Hash) error {
	if m == 0 || m > n {
		return ErrInvalidProof
	}
	if m == n {
		if len(proof) == 0 && rootM == rootN {
			return nil
		}
		return ErrInvalidProof
	}
	var rebuild func(m, n uint64, b bool, p []Hash) (oldH, newH Hash, rest []Hash, ok bool)
	rebuild = func(m, n uint64, b bool, p []Hash) (Hash, Hash, []Hash, bool) {
		if m == n {
			if b {
				return rootM, rootM, p, true
			}
			if len(p) == 0 {
				return Hash{}, Hash{}, nil, false
			}
			h := p[len(p)-1]
			return h, h, p[:len(p)-1], true
		}
		if len(p) == 0 {
			return Hash{}, Hash{}, nil, false
		}
		sib, rest := p[len(p)-1], p[:len(p)-1]
		k := splitPoint(n)
		if m <= k {
			oldH, newH, rest, ok := rebuild(m, k, b, rest)
			return oldH, NodeHash(heightFor(n), newH, sib), rest, ok
		}
		oldH, newH, rest, ok := rebuild(m-k, n-k, false, rest)
		return NodeHash(heightFor(m), sib, oldH), NodeHash(heightFor(n), sib, newH), rest, ok
	}
	oldH, newH, rest, ok := rebuild(m, n, true, proof)
	if !ok || len(rest) != 0 || oldH != rootM || newH != rootN {
		return ErrInvalidProof
	}
	return nil
}

// VerifyInclusion checks that leaf is the leaf at index in the tree of the
// given size whose root is root. It needs no access to the log.
//
// The tree size is bound to the root only by whoever vouches for the pair
// (a signed tree head); like RFC 9162, the same path can be valid for
// neighbouring sizes when the tree shape around the leaf is the same.
func VerifyInclusion(index, size uint64, leaf Hash, proof []Hash, root Hash) error {
	if size == 0 || index >= size {
		return ErrInvalidProof
	}
	// rebuild walks down from the top: the top-level sibling is the last
	// proof element, the next level the one before it, and so on.
	var rebuild func(lo, hi uint64, p []Hash) (Hash, []Hash, bool)
	rebuild = func(lo, hi uint64, p []Hash) (Hash, []Hash, bool) {
		if hi-lo == 1 {
			return leaf, p, true
		}
		if len(p) == 0 {
			return Hash{}, nil, false
		}
		sib, rest := p[len(p)-1], p[:len(p)-1]
		k := splitPoint(hi - lo)
		height := heightFor(hi - lo)
		if index < lo+k {
			h, rest, ok := rebuild(lo, lo+k, rest)
			return NodeHash(height, h, sib), rest, ok
		}
		h, rest, ok := rebuild(lo+k, hi, rest)
		return NodeHash(height, sib, h), rest, ok
	}
	got, rest, ok := rebuild(0, size, proof)
	if !ok || len(rest) != 0 || got != root {
		return ErrInvalidProof
	}
	return nil
}
