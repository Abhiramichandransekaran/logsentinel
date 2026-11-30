// Package blake3 is a from-scratch implementation of the BLAKE3 hash function
// (hash mode, 32-byte output), written from the BLAKE3 specification
// (O'Connor, Aumasson, Neves, Wilcox-O'Hearn, 2020) and checked against the
// BLAKE3 team's official test vectors.
//
// BLAKE3 splits the input into 1024-byte chunks, compresses each chunk's
// 64-byte blocks into a chaining value, and combines chunk chaining values
// in a binary tree. The ROOT flag is applied only to the final compression,
// which is why the last block of the last chunk is kept until Sum256.
//
// Keyed hashing, key derivation and extended output are not implemented:
// LogSentinel only needs the plain 32-byte hash.
package blake3

import (
	"encoding/binary"
	"math/bits"
)

const (
	chunkLen = 1024
	blockLen = 64

	flagChunkStart = 1 << 0
	flagChunkEnd   = 1 << 1
	flagParent     = 1 << 2
	flagRoot       = 1 << 3
)

// iv is the same as SHA-256's initial hash value.
var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var msgPermutation = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

// g is the quarter-round mixing function.
func g(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func round(s *[16]uint32, m *[16]uint32) {
	// columns
	g(s, 0, 4, 8, 12, m[0], m[1])
	g(s, 1, 5, 9, 13, m[2], m[3])
	g(s, 2, 6, 10, 14, m[4], m[5])
	g(s, 3, 7, 11, 15, m[6], m[7])
	// diagonals
	g(s, 0, 5, 10, 15, m[8], m[9])
	g(s, 1, 6, 11, 12, m[10], m[11])
	g(s, 2, 7, 8, 13, m[12], m[13])
	g(s, 3, 4, 9, 14, m[14], m[15])
}

func permute(m *[16]uint32) {
	var p [16]uint32
	for i, j := range msgPermutation {
		p[i] = m[j]
	}
	*m = p
}

// compress is the BLAKE3 compression function: 7 rounds over a 16-word state.
func compress(cv *[8]uint32, block *[16]uint32, counter uint64, blen, flags uint32) [16]uint32 {
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
		iv[0], iv[1], iv[2], iv[3],
		uint32(counter), uint32(counter >> 32), blen, flags,
	}
	m := *block
	for r := 0; r < 7; r++ {
		round(&s, &m)
		if r < 6 {
			permute(&m)
		}
	}
	for i := 0; i < 8; i++ {
		s[i] ^= s[i+8]
		s[i+8] ^= cv[i]
	}
	return s
}

func first8(s [16]uint32) (cv [8]uint32) {
	copy(cv[:], s[:8])
	return cv
}

// wordsOf reads a (zero-padded) 64-byte block as 16 little-endian words.
func wordsOf(b *[blockLen]byte) (w [16]uint32) {
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	return w
}

// output is a compression that has not been run yet, so the caller can still
// decide whether it is the root (and add the ROOT flag) or an inner node.
type output struct {
	cv      [8]uint32
	block   [16]uint32
	counter uint64
	blen    uint32
	flags   uint32
}

func (o *output) chainingValue() [8]uint32 {
	return first8(compress(&o.cv, &o.block, o.counter, o.blen, o.flags))
}

// rootBytes is the first 32 bytes of the root output (output block 0).
func (o *output) rootBytes() (out [32]byte) {
	s := compress(&o.cv, &o.block, 0, o.blen, o.flags|flagRoot)
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[4*i:], s[i])
	}
	return out
}

func parentOutput(left, right [8]uint32) output {
	o := output{cv: iv, blen: blockLen, flags: flagParent}
	copy(o.block[:8], left[:])
	copy(o.block[8:], right[:])
	return o
}

// chunkState hashes one 1024-byte chunk, one 64-byte block at a time.
type chunkState struct {
	cv               [8]uint32
	counter          uint64 // chunk index
	block            [blockLen]byte
	blockLen         int
	blocksCompressed int
}

func newChunkState(counter uint64) chunkState {
	return chunkState{cv: iv, counter: counter}
}

func (c *chunkState) len() int { return blockLen*c.blocksCompressed + c.blockLen }

func (c *chunkState) startFlag() uint32 {
	if c.blocksCompressed == 0 {
		return flagChunkStart
	}
	return 0
}

func (c *chunkState) update(in []byte) {
	for len(in) > 0 {
		// A full block is compressed only when more input follows, because
		// the chunk's last block needs CHUNK_END (and maybe ROOT).
		if c.blockLen == blockLen {
			w := wordsOf(&c.block)
			c.cv = first8(compress(&c.cv, &w, c.counter, blockLen, c.startFlag()))
			c.blocksCompressed++
			c.block = [blockLen]byte{}
			c.blockLen = 0
		}
		n := copy(c.block[c.blockLen:], in)
		c.blockLen += n
		in = in[n:]
	}
}

func (c *chunkState) output() output {
	return output{
		cv:      c.cv,
		block:   wordsOf(&c.block),
		counter: c.counter,
		blen:    uint32(c.blockLen),
		flags:   c.startFlag() | flagChunkEnd,
	}
}

// Hasher computes BLAKE3 incrementally. The zero value is not ready; use New.
type Hasher struct {
	chunk  chunkState
	stack  [54][8]uint32 // 2^54 chunks is the BLAKE3 input limit
	stackN int
}

// New returns a Hasher for the plain 32-byte BLAKE3 hash.
func New() *Hasher {
	return &Hasher{chunk: newChunkState(0)}
}

// Reset returns h to the empty state.
func (h *Hasher) Reset() { *h = Hasher{chunk: newChunkState(0)} }

// addChunkCV pushes a finished chunk's chaining value, first merging every
// completed subtree: the number of merges is the number of trailing zero
// bits of the total chunk count.
func (h *Hasher) addChunkCV(cv [8]uint32, total uint64) {
	for total&1 == 0 {
		h.stackN--
		p := parentOutput(h.stack[h.stackN], cv)
		cv = p.chainingValue()
		total >>= 1
	}
	h.stack[h.stackN] = cv
	h.stackN++
}

// Write adds p to the hash. It never returns an error.
func (h *Hasher) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		// Finish a full chunk only when more input follows (see update).
		if h.chunk.len() == chunkLen {
			o := h.chunk.output()
			total := h.chunk.counter + 1
			h.addChunkCV(o.chainingValue(), total)
			h.chunk = newChunkState(total)
		}
		take := min(chunkLen-h.chunk.len(), len(p))
		h.chunk.update(p[:take])
		p = p[take:]
	}
	return n, nil
}

// Sum256 returns the hash of everything written so far without changing
// the Hasher's state.
func (h *Hasher) Sum256() [32]byte {
	o := h.chunk.output()
	for i := h.stackN - 1; i >= 0; i-- {
		o = parentOutput(h.stack[i], o.chainingValue())
	}
	return o.rootBytes()
}

// Sum256 returns the BLAKE3 hash of data.
func Sum256(data []byte) [32]byte {
	var h Hasher
	h.chunk = newChunkState(0)
	h.Write(data)
	return h.Sum256()
}
