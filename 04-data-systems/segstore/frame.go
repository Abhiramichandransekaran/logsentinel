// Package segstore is an append-only, segmented log with a sparse offset
// index: the on-disk half of LogSentinel's storage.
//
// Layout for one log directory:
//
//	00000000000000000001.seg   sealed (read-only) segment, records 1..1000
//	00000000000000000001.idx   sparse index for that segment
//	00000000000000001001.seg   active segment (appends go here)
//	00000000000000001001.idx
//
// Segment file = 8-byte magic "LSSEG001" followed by frames:
//
//	+---------+---------+-----------+-------------------+
//	| len u32 | seq u64 | crc32c u32| data (len bytes)  |
//	+---------+---------+-----------+-------------------+
//	  big-endian; crc covers seq||data
//
// Index file = repeated 16-byte entries {seq u64, offset u64}, written for the
// first record of a segment and every IndexInterval records after that. A
// lookup binary-searches the index for the nearest entry <= seq and scans
// forward at most IndexInterval-1 frames.
//
// CRCs detect accidental corruption (torn writes, bit rot). They do NOT stop
// an attacker, who can simply recompute them; adversarial tampering is caught
// by the hash chain one layer up.
package segstore

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

const (
	magic        = "LSSEG001"
	headerSize   = int64(len(magic))
	frameHdrSize = 16
	indexEntry   = 16
	maxFrameData = 16 << 20
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// ErrCorrupt means a frame failed its CRC or structural checks.
var ErrCorrupt = errors.New("segstore: corrupt frame")

func frameCRC(seq uint64, data []byte) uint32 {
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	c := crc32.Update(0, castagnoli, s[:])
	return crc32.Update(c, castagnoli, data)
}

func encodeFrame(seq uint64, data []byte) []byte {
	buf := make([]byte, frameHdrSize+len(data))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(data)))
	binary.BigEndian.PutUint64(buf[4:12], seq)
	binary.BigEndian.PutUint32(buf[12:16], frameCRC(seq, data))
	copy(buf[16:], data)
	return buf
}

// readFrame reads one frame at the reader's current position.
// io.EOF means a clean end; io.ErrUnexpectedEOF means a torn (partial) frame.
func readFrame(r io.Reader) (seq uint64, data []byte, err error) {
	var hdr [frameHdrSize]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[0:4])
	if n > maxFrameData {
		return 0, nil, fmt.Errorf("%w: frame length %d", ErrCorrupt, n)
	}
	seq = binary.BigEndian.Uint64(hdr[4:12])
	want := binary.BigEndian.Uint32(hdr[12:16])
	data = make([]byte, n)
	if _, err = io.ReadFull(r, data); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	if frameCRC(seq, data) != want {
		return seq, data, fmt.Errorf("%w: crc mismatch at seq %d", ErrCorrupt, seq)
	}
	return seq, data, nil
}
