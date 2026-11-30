package mmr

import "math/rand/v2"

// This file is the brute-force reference: RFC 9162 section 2.1 written out
// literally over a slice of leaf hashes, using LogSentinel's hash rules. The
// engine never uses it; tests compare the engine against it.

// largestPow2Below is the k of RFC 9162: the largest power of two < n (n > 1).
func largestPow2Below(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// refMTH is MTH(D[n]).
func refMTH(leaves []Hash) Hash {
	switch n := len(leaves); n {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	default:
		k := largestPow2Below(n)
		return NodeHash(heightFor(uint64(n)), refMTH(leaves[:k]), refMTH(leaves[k:]))
	}
}

// refPATH is PATH(m, D[n]): the audit path of leaf m.
func refPATH(m int, leaves []Hash) []Hash {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := largestPow2Below(n)
	if m < k {
		return append(refPATH(m, leaves[:k]), refMTH(leaves[k:]))
	}
	return append(refPATH(m-k, leaves[k:]), refMTH(leaves[:k]))
}

// refPROOF is PROOF(m, D[n]) = SUBPROOF(m, D[n], true).
func refPROOF(m int, leaves []Hash) []Hash { return refSUBPROOF(m, leaves, true) }

func refSUBPROOF(m int, leaves []Hash, b bool) []Hash {
	n := len(leaves)
	if m == n {
		if b {
			return nil
		}
		return []Hash{refMTH(leaves)}
	}
	k := largestPow2Below(n)
	if m <= k {
		return append(refSUBPROOF(m, leaves[:k], b), refMTH(leaves[k:]))
	}
	return append(refSUBPROOF(m-k, leaves[k:], false), refMTH(leaves[:k]))
}

// randomLeaves returns n leaf hashes of random payloads.
func randomLeaves(rng *rand.Rand, n int) []Hash {
	out := make([]Hash, n)
	buf := make([]byte, 48)
	for i := range out {
		for j := range buf {
			buf[j] = byte(rng.Uint32())
		}
		out[i] = LeafHash(uint64(i), buf)
	}
	return out
}

func buildTree(leaves []Hash) *MemTree {
	t := NewMemTree()
	for _, l := range leaves {
		t.AppendLeaf(l)
	}
	return t
}
