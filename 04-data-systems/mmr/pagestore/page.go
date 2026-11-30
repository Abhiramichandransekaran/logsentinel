// Package pagestore keeps fixed-size records in write-once 4 KiB pages on
// disk, with CRC32C on every page, XOR parity per 16-page stripe, an A/B
// superblock as the commit point, and crash and bit-rot recovery. It is the
// storage under LogSentinel v2's Merkle Mountain Range.
//
// Page layout (4096 bytes, big-endian):
//
//	[0:4]   magic "LSMP"
//	[4]     format version (1)
//	[5]     kind (1 = MMR nodes, 2 = leaf references)
//	[6:8]   number of records in the page
//	[8:12]  generation epoch (incremented every time the store is opened)
//	[12:20] index of the first record in the page
//	[20:28] zero
//	[28:32] CRC32C (Castagnoli) of [0:28] and [32:4096]
//	[32:]   records, then zero padding
//
// CRCs catch accidental damage (torn writes, bit rot). They do not stop an
// attacker, who can recompute them; the Merkle root above catches that.
package pagestore

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"unsafe"
)

const (
	PageSize    = 4096
	HeaderSize  = 32
	PayloadSize = PageSize - HeaderSize

	KindNode uint8 = 1
	KindRef  uint8 = 2

	pageMagic   = "LSMP"
	pageVersion = 1
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ErrPageCorrupt means a page failed its CRC or structural checks.
var ErrPageCorrupt = errors.New("pagestore: corrupt page")

// PageHeader is the metadata at the start of every page.
type PageHeader struct {
	Kind  uint8
	Count uint16 // records in the page
	Epoch uint32 // generation that wrote the page
	Start uint64 // index of the first record
}

func pageCRC(p []byte) uint32 {
	c := crc32.Update(0, castagnoli, p[:28])
	return crc32.Update(c, castagnoli, p[HeaderSize:PageSize])
}

// EncodePage writes header and payload into dst (len PageSize), zero-padding
// the rest of the page, and seals it with the CRC.
func EncodePage(dst []byte, h PageHeader, payload []byte) {
	if len(dst) != PageSize || len(payload) > PayloadSize {
		panic("pagestore: EncodePage size")
	}
	copy(dst[0:4], pageMagic)
	dst[4] = pageVersion
	dst[5] = h.Kind
	binary.BigEndian.PutUint16(dst[6:8], h.Count)
	binary.BigEndian.PutUint32(dst[8:12], h.Epoch)
	binary.BigEndian.PutUint64(dst[12:20], h.Start)
	clear(dst[20:28])
	n := copy(dst[HeaderSize:], payload)
	clear(dst[HeaderSize+n:])
	binary.BigEndian.PutUint32(dst[28:32], pageCRC(dst))
}

// DecodePage checks a page and returns its header and its full payload area
// (PayloadSize bytes, aliasing src).
func DecodePage(src []byte) (PageHeader, []byte, error) {
	if len(src) != PageSize || string(src[0:4]) != pageMagic || src[4] != pageVersion {
		return PageHeader{}, nil, ErrPageCorrupt
	}
	if binary.BigEndian.Uint32(src[28:32]) != pageCRC(src) {
		return PageHeader{}, nil, ErrPageCorrupt
	}
	h := PageHeader{
		Kind:  src[5],
		Count: binary.BigEndian.Uint16(src[6:8]),
		Epoch: binary.BigEndian.Uint32(src[8:12]),
		Start: binary.BigEndian.Uint64(src[12:20]),
	}
	if h.Kind != KindNode && h.Kind != KindRef {
		return PageHeader{}, nil, ErrPageCorrupt
	}
	return h, src[HeaderSize:PageSize], nil
}

// AlignedBuffer returns n bytes starting at a 4096-byte aligned address, as
// direct I/O requires.
func AlignedBuffer(n int) []byte {
	b := make([]byte, n+PageSize)
	off := int(uintptr(unsafe.Pointer(&b[0])) & (PageSize - 1))
	if off != 0 {
		off = PageSize - off
	}
	return b[off : off+n : off+n]
}

func aligned(b []byte) bool { return uintptr(unsafe.Pointer(&b[0]))&(PageSize-1) == 0 }
