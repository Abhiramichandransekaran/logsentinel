package segstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func rec(i uint64) []byte { return []byte(fmt.Sprintf(`{"seq":%d,"msg":"event number %d"}`, i, i)) }

func fill(t *testing.T, l *Log, from, to uint64) {
	t.Helper()
	for i := from; i <= to; i++ {
		if _, err := l.Append(i, rec(i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	if err := l.Sync(); err != nil {
		t.Fatal(err)
	}
}

func TestAppendReadRollAndSparseIndex(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir, Options{MaxSegmentRecords: 100, IndexInterval: 8})
	if err != nil {
		t.Fatal(err)
	}
	fill(t, l, 1, 350)

	segs := l.Segments()
	if len(segs) != 4 {
		t.Fatalf("want 4 segments, got %d", len(segs))
	}
	for i, s := range segs[:3] {
		if !s.Sealed || s.Records != 100 || s.IndexEntries != 13 {
			t.Fatalf("segment %d: %+v", i, s)
		}
	}
	for _, seq := range []uint64{1, 8, 9, 100, 101, 257, 350} {
		got, _, err := l.Read(seq)
		if err != nil || !bytes.Equal(got, rec(seq)) {
			t.Fatalf("read %d: %q %v", seq, got, err)
		}
	}
	if _, _, err := l.Read(351); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	if _, err := l.Append(999, nil); !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("want out of order, got %v", err)
	}

	// Scan from the middle of a sealed segment across segment boundaries.
	var seen []uint64
	if err := l.Scan(95, func(seq uint64, data []byte) error { seen = append(seen, seq); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 256 || seen[0] != 95 || seen[len(seen)-1] != 350 {
		t.Fatalf("scan saw %d records [%d..%d]", len(seen), seen[0], seen[len(seen)-1])
	}
	l.Close()

	// Reopen: state and indexes are recovered from disk.
	l2, err := Open(dir, Options{MaxSegmentRecords: 100, IndexInterval: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.NextSeq() != 351 {
		t.Fatalf("next after reopen = %d", l2.NextSeq())
	}
	fill(t, l2, 351, 360)
	if got, _, _ := l2.Read(355); !bytes.Equal(got, rec(355)) {
		t.Fatal("read after reopen")
	}
}

func TestTruncateRollsBackActiveOnly(t *testing.T) {
	l, err := Open(t.TempDir(), Options{MaxSegmentRecords: 10, IndexInterval: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fill(t, l, 1, 25)
	if err := l.TruncateFrom(23); err != nil {
		t.Fatal(err)
	}
	if l.NextSeq() != 23 {
		t.Fatalf("next = %d", l.NextSeq())
	}
	fill(t, l, 23, 24) // re-append after rollback
	if err := l.TruncateFrom(5); !errors.Is(err, ErrSealed) {
		t.Fatalf("sealed segments must be immutable, got %v", err)
	}
}

func TestTornWriteRecovery(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir, Options{})
	fill(t, l, 1, 5)
	l.Close()

	// Simulate a crash mid-write: garbage half-frame at the tail.
	p := filepath.Join(dir, segName(1)+".seg")
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.Write([]byte{0, 0, 0, 40, 0, 0, 0, 0, 0, 0, 0, 6, 1, 2})
	f.Close()

	l2, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if l2.NextSeq() != 6 || l2.Recovery.TruncatedBytes != 14 {
		t.Fatalf("next=%d recovery=%+v", l2.NextSeq(), l2.Recovery)
	}
	fill(t, l2, 6, 6)
}

func TestCRCDetectsBitRotButNotForgery(t *testing.T) {
	dir := t.TempDir()
	l, _ := Open(dir, Options{MaxSegmentRecords: 4})
	fill(t, l, 1, 10)

	// Forgery: attacker rewrites a sealed record and fixes the CRC. Storage
	// layer cannot tell - that is the hash chain's job.
	if _, err := l.UnsafeRewrite(2, func(b []byte) []byte { return bytes.Replace(b, []byte("event"), []byte("EVENT"), 1) }); err != nil {
		t.Fatal(err)
	}
	if err := l.Scan(1, func(uint64, []byte) error { return nil }); err != nil {
		t.Fatalf("forged frame has a valid CRC, scan should pass: %v", err)
	}
	l.Close()

	// Bit rot: flip a byte without fixing the CRC.
	p := filepath.Join(dir, segName(5)+".seg")
	os.Chmod(p, 0o644)
	raw, _ := os.ReadFile(p)
	raw[len(raw)-3] ^= 0xFF
	os.WriteFile(p, raw, 0o644)

	l2, _ := Open(dir, Options{MaxSegmentRecords: 4})
	defer l2.Close()
	err := l2.Scan(1, func(uint64, []byte) error { return nil })
	var se *ScanError
	if !errors.As(err, &se) || !errors.Is(err, ErrCorrupt) || se.Seq != 8 {
		t.Fatalf("want corrupt at seq 8, got %v", err)
	}
}
