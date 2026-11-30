// Package mmr is LogSentinel v2's Merkle Mountain Range: an append-only
// Merkle tree whose roots and proofs follow the shape of RFC 9162 (Certificate
// Transparency v2), hashed with BLAKE3 and domain-separated as the v2 spec
// requires:
//
//	leaf:  H = BLAKE3(0x00 || p || data)              p = leaf index, 8 bytes big-endian
//	node:  H = BLAKE3(0x01 || height || left || right) height = ceil(log2(leaves covered)), 1 byte
//
// The 0x00/0x01 prefixes keep a leaf from ever being passed off as an inner
// node (or the reverse), which is what a second-preimage "tree splicing"
// attack needs. Putting p into the leaf hash also binds every event to its
// position. Because of p and height the hashes differ from RFC 9162's
// SHA-256 ones: proofs are RFC 9162-shaped, not byte-compatible.
package mmr

import (
	"encoding/binary"
	"encoding/hex"
	"math/bits"

	"mmr/blake3"
)

// Hash is a 32-byte BLAKE3 digest.
type Hash [32]byte

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// LeafHash is the hash of the leaf at index p with the given event bytes.
func LeafHash(p uint64, data []byte) Hash {
	h := blake3.New()
	var hdr [9]byte
	hdr[0] = 0x00
	binary.BigEndian.PutUint64(hdr[1:], p)
	h.Write(hdr[:])
	h.Write(data)
	return h.Sum256()
}

// NodeHash is the hash of an inner node of the given height.
func NodeHash(height uint8, left, right Hash) Hash {
	var in [2 + 64]byte
	in[0] = 0x01
	in[1] = height
	copy(in[2:], left[:])
	copy(in[34:], right[:])
	return blake3.Sum256(in[:])
}

// EmptyRoot is the root of a log with no leaves: BLAKE3 of the empty string.
func EmptyRoot() Hash { return blake3.Sum256(nil) }

// heightFor is the height of a node covering size leaves: ceil(log2(size)).
// A perfect subtree of 2^h leaves has height h, and a node joining peaks
// gets the height of the smallest perfect tree that could hold its leaves.
func heightFor(size uint64) uint8 {
	if size <= 1 {
		return 0
	}
	return uint8(bits.Len64(size - 1))
}
