package store

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"logsentinel/internal/chain"
	"mmr"
)

// parseHash decodes a hex leaf hash from mmr_leaves.
func parseHash(s string) (mmr.Hash, error) {
	var h mmr.Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		return h, fmt.Errorf("bad leaf hash %q", s)
	}
	copy(h[:], b)
	return h, nil
}

// CanonicalEvent is the byte string an event's MMR leaf commits to
// (leaf hash = BLAKE3(0x00 || leaf index || CanonicalEvent)). Every field is
// prefixed with its length (u32 big-endian), so no choice of field contents
// can make two different events encode alike, without relying on v1's
// "no '|' in fields" rule.
//
// Fields, in order: stream_id, seq_no (8 bytes big-endian), event_id,
// occurred_at (v1 canonical time string), actor, action, severity,
// canonical payload JSON.
func CanonicalEvent(l *chain.Link) []byte {
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], uint64(l.Seq))
	fields := [][]byte{[]byte(l.StreamID), seq[:], []byte(l.EventID), []byte(l.OccurredAt),
		[]byte(l.Actor), []byte(l.Action), []byte(l.Severity), []byte(l.Payload)}
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	out := make([]byte, 0, n)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

var errBadLeafRef = errors.New("store: malformed MMR leaf reference")

// encodeLeafRef is what the MMR stores next to each leaf to find its event:
// [len(stream_id) u8][stream_id][seq_no u64 big-endian], at most 73 bytes
// (stream ids are at most 64 bytes).
func encodeLeafRef(stream string, seq int64) []byte {
	b := make([]byte, 0, 1+len(stream)+8)
	b = append(b, byte(len(stream)))
	b = append(b, stream...)
	return binary.BigEndian.AppendUint64(b, uint64(seq))
}

func decodeLeafRef(b []byte) (string, int64, error) {
	if len(b) < 1 || len(b) != 1+int(b[0])+8 {
		return "", 0, errBadLeafRef
	}
	n := int(b[0])
	return string(b[1 : 1+n]), int64(binary.BigEndian.Uint64(b[1+n:])), nil
}

// DecodeLeafRef returns the (stream_id, seq_no) a leaf was appended for.
func DecodeLeafRef(b []byte) (string, int64, error) { return decodeLeafRef(b) }
