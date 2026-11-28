package segstore

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Options tune segment rolling and index density.
type Options struct {
	MaxSegmentBytes   int64 // roll when the active segment reaches this size
	MaxSegmentRecords int   // ...or this many records
	IndexInterval     int   // one sparse index entry every N records
}

func (o *Options) defaults() {
	if o.MaxSegmentBytes <= 0 {
		o.MaxSegmentBytes = 4 << 20
	}
	if o.MaxSegmentRecords <= 0 {
		o.MaxSegmentRecords = 1000
	}
	if o.IndexInterval <= 0 {
		o.IndexInterval = 32
	}
}

var (
	ErrOutOfOrder = errors.New("segstore: append sequence out of order")
	ErrNotFound   = errors.New("segstore: sequence not found")
	ErrSealed     = errors.New("segstore: segment is sealed (immutable)")
)

type idxEnt struct{ Seq, Off uint64 }

type segment struct {
	base    uint64
	path    string
	idxPath string
	sealed  bool
	count   int
	size    int64
	index   []idxEnt
}

// SegmentInfo is a read-only description of a segment.
type SegmentInfo struct {
	File         string `json:"file"`
	BaseSeq      uint64 `json:"base_seq"`
	Records      int    `json:"records"`
	Bytes        int64  `json:"bytes"`
	Sealed       bool   `json:"sealed"`
	IndexEntries int    `json:"index_entries"`
}

// Position locates a frame on disk.
type Position struct {
	Segment string `json:"segment"`
	Offset  int64  `json:"offset"`
	Size    int    `json:"size"`
}

// RecoveryReport describes what Open had to repair.
type RecoveryReport struct {
	TruncatedBytes int64
	Reason         string
}

// Log is a single append-only sequence of records numbered from 1.
type Log struct {
	mu       sync.RWMutex
	dir      string
	opts     Options
	segs     []*segment
	f        *os.File // active segment
	idx      *os.File // active index
	next     uint64
	Recovery RecoveryReport
}

func segName(base uint64) string { return fmt.Sprintf("%020d", base) }

// Open opens (or creates) a log in dir, recovering a torn tail if needed.
func Open(dir string, opts Options) (*Log, error) {
	opts.defaults()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	l := &Log{dir: dir, opts: opts, next: 1}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".seg") {
			continue
		}
		base, err := strconv.ParseUint(strings.TrimSuffix(name, ".seg"), 10, 64)
		if err != nil {
			continue
		}
		p := filepath.Join(dir, name)
		l.segs = append(l.segs, &segment{base: base, path: p, idxPath: strings.TrimSuffix(p, ".seg") + ".idx"})
	}
	sort.Slice(l.segs, func(i, j int) bool { return l.segs[i].base < l.segs[j].base })

	for i, s := range l.segs {
		last := i == len(l.segs)-1
		if !last {
			s.sealed = true
			s.count = int(l.segs[i+1].base - s.base)
			if st, err := os.Stat(s.path); err == nil {
				s.size = st.Size()
			}
			if s.index, err = readIndex(s.idxPath); err != nil || len(s.index) == 0 {
				if _, _, s.index, _, err = scanSegment(s.path, s.base, opts.IndexInterval); err != nil {
					return nil, fmt.Errorf("rebuild index %s: %w", s.path, err)
				}
			}
			continue
		}
		// Active segment: full scan, truncate any torn/corrupt tail.
		count, good, index, total, err := scanSegment(s.path, s.base, opts.IndexInterval)
		if err != nil && !errors.Is(err, ErrCorrupt) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
		if total > good {
			if err := os.Truncate(s.path, good); err != nil {
				return nil, err
			}
			l.Recovery = RecoveryReport{TruncatedBytes: total - good, Reason: fmt.Sprint(err)}
		}
		if good < headerSize { // crashed while creating the segment
			if err := os.WriteFile(s.path, []byte(magic), 0o644); err != nil {
				return nil, err
			}
			good, count, index = headerSize, 0, nil
		}
		s.count, s.size, s.index = count, good, index
		if err := writeIndex(s.idxPath, index); err != nil {
			return nil, err
		}
		if l.f, err = os.OpenFile(s.path, os.O_RDWR, 0o644); err != nil {
			return nil, err
		}
		if l.idx, err = os.OpenFile(s.idxPath, os.O_RDWR, 0o644); err != nil {
			return nil, err
		}
	}
	if n := len(l.segs); n > 0 {
		s := l.segs[n-1]
		l.next = s.base + uint64(s.count)
	}
	return l, nil
}

// scanSegment validates every frame. It returns the record count, the offset
// just after the last good frame, the rebuilt sparse index and the file size.
func scanSegment(path string, base uint64, interval int) (count int, good int64, index []idxEnt, total int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, 0, nil, 0, err
	}
	total = st.Size()
	br := bufio.NewReaderSize(f, 64<<10)
	var m [len(magic)]byte
	if _, err := io.ReadFull(br, m[:]); err != nil || string(m[:]) != magic {
		return 0, 0, nil, total, fmt.Errorf("%w: bad magic in %s", ErrCorrupt, path)
	}
	off := headerSize
	for {
		seq, data, rerr := readFrame(br)
		if rerr == io.EOF {
			return count, off, index, total, nil
		}
		if rerr == nil && seq != base+uint64(count) {
			rerr = fmt.Errorf("%w: expected seq %d got %d", ErrCorrupt, base+uint64(count), seq)
		}
		if rerr != nil {
			return count, off, index, total, rerr
		}
		if count%interval == 0 {
			index = append(index, idxEnt{Seq: seq, Off: uint64(off)})
		}
		off += int64(frameHdrSize + len(data))
		count++
	}
}

func readIndex(path string) ([]idxEnt, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw)%indexEntry != 0 {
		return nil, fmt.Errorf("%w: index size", ErrCorrupt)
	}
	out := make([]idxEnt, 0, len(raw)/indexEntry)
	for i := 0; i < len(raw); i += indexEntry {
		out = append(out, idxEnt{binary.BigEndian.Uint64(raw[i:]), binary.BigEndian.Uint64(raw[i+8:])})
	}
	return out, nil
}

func encodeIndex(es []idxEnt) []byte {
	buf := make([]byte, len(es)*indexEntry)
	for i, e := range es {
		binary.BigEndian.PutUint64(buf[i*indexEntry:], e.Seq)
		binary.BigEndian.PutUint64(buf[i*indexEntry+8:], e.Off)
	}
	return buf
}

func writeIndex(path string, es []idxEnt) error {
	_ = os.Chmod(path, 0o644)
	return os.WriteFile(path, encodeIndex(es), 0o644)
}

// NextSeq is the sequence number the next Append must use.
func (l *Log) NextSeq() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.next
}

// LastSeq is the highest stored sequence (0 if empty).
func (l *Log) LastSeq() uint64 { return l.NextSeq() - 1 }

func (l *Log) active() *segment {
	if len(l.segs) == 0 {
		return nil
	}
	return l.segs[len(l.segs)-1]
}

// roll seals the active segment and starts a new one at base.
func (l *Log) roll(base uint64) error {
	if a := l.active(); a != nil {
		if err := l.f.Sync(); err != nil {
			return err
		}
		if err := l.idx.Sync(); err != nil {
			return err
		}
		l.f.Close()
		l.idx.Close()
		a.sealed = true
		// Sealed segments are made read-only on disk.
		_ = os.Chmod(a.path, 0o444)
		_ = os.Chmod(a.idxPath, 0o444)
	}
	s := &segment{base: base, path: filepath.Join(l.dir, segName(base)+".seg"), idxPath: filepath.Join(l.dir, segName(base)+".idx"), size: headerSize}
	f, err := os.OpenFile(s.path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte(magic)); err != nil {
		f.Close()
		return err
	}
	idx, err := os.OpenFile(s.idxPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.idx = f, idx
	l.segs = append(l.segs, s)
	return nil
}

// Append writes one record. seq must equal NextSeq(). Data is buffered in the
// OS page cache; call Sync to make a batch durable (group commit).
func (l *Log) Append(seq uint64, data []byte) (Position, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq != l.next {
		return Position{}, fmt.Errorf("%w: want %d got %d", ErrOutOfOrder, l.next, seq)
	}
	a := l.active()
	frame := encodeFrame(seq, data)
	if a == nil || (a.count > 0 && (a.count >= l.opts.MaxSegmentRecords || a.size+int64(len(frame)) > l.opts.MaxSegmentBytes)) {
		if err := l.roll(seq); err != nil {
			return Position{}, err
		}
		a = l.active()
	}
	off := a.size
	if _, err := l.f.WriteAt(frame, off); err != nil {
		return Position{}, err
	}
	if a.count%l.opts.IndexInterval == 0 {
		e := idxEnt{Seq: seq, Off: uint64(off)}
		if _, err := l.idx.WriteAt(encodeIndex([]idxEnt{e}), int64(len(a.index))*indexEntry); err != nil {
			return Position{}, err
		}
		a.index = append(a.index, e)
	}
	a.count++
	a.size += int64(len(frame))
	l.next++
	return Position{Segment: filepath.Base(a.path), Offset: off, Size: len(frame)}, nil
}

// Sync flushes the active segment and index to stable storage.
func (l *Log) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	return l.idx.Sync()
}

// TruncateFrom removes records >= seq. Only the active segment may be
// truncated; sealed segments are immutable. Used to roll back a batch whose
// database transaction failed, or to reconcile after a crash.
func (l *Log) TruncateFrom(seq uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq >= l.next {
		return nil
	}
	a := l.active()
	if a == nil || seq < a.base {
		return ErrSealed
	}
	off, err := l.locate(a, seq)
	if err != nil {
		return err
	}
	if err := l.f.Truncate(off); err != nil {
		return err
	}
	keep := sort.Search(len(a.index), func(i int) bool { return a.index[i].Seq >= seq })
	a.index = a.index[:keep]
	if err := l.idx.Truncate(int64(keep) * indexEntry); err != nil {
		return err
	}
	a.count = int(seq - a.base)
	a.size = off
	l.next = seq
	return nil
}

func (l *Log) find(seq uint64) *segment {
	i := sort.Search(len(l.segs), func(i int) bool { return l.segs[i].base > seq }) - 1
	if i < 0 || seq >= l.next {
		return nil
	}
	return l.segs[i]
}

// locate returns the byte offset of seq inside s using the sparse index.
func (l *Log) locate(s *segment, seq uint64) (int64, error) {
	i := sort.Search(len(s.index), func(i int) bool { return s.index[i].Seq > seq }) - 1
	off := headerSize
	cur := s.base
	if i >= 0 {
		off, cur = int64(s.index[i].Off), s.index[i].Seq
	}
	f, err := os.Open(s.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	br := bufio.NewReader(io.NewSectionReader(f, off, s.size-off))
	for {
		if cur == seq {
			return off, nil
		}
		_, data, err := readFrame(br)
		if err != nil {
			return 0, err
		}
		off += int64(frameHdrSize + len(data))
		cur++
	}
}

// Read returns the data for seq plus its on-disk position.
func (l *Log) Read(seq uint64) ([]byte, Position, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := l.find(seq)
	if s == nil {
		return nil, Position{}, ErrNotFound
	}
	off, err := l.locate(s, seq)
	if err != nil {
		return nil, Position{}, err
	}
	f, err := os.Open(s.path)
	if err != nil {
		return nil, Position{}, err
	}
	defer f.Close()
	got, data, err := readFrame(io.NewSectionReader(f, off, s.size-off))
	if err != nil {
		return nil, Position{}, err
	}
	if got != seq {
		return nil, Position{}, fmt.Errorf("%w: index pointed at seq %d, wanted %d", ErrCorrupt, got, seq)
	}
	return data, Position{Segment: filepath.Base(s.path), Offset: off, Size: frameHdrSize + len(data)}, nil
}

// Scan calls fn for every record with seq >= from, in order. It stops at the
// first structural/CRC error and returns it (wrapped with the sequence).
func (l *Log) Scan(from uint64, fn func(seq uint64, data []byte) error) error {
	l.mu.RLock()
	type snap struct {
		path       string
		base, end  uint64
		size, from int64
	}
	var plan []snap
	for i, s := range l.segs {
		end := s.base + uint64(s.count)
		if i == len(l.segs)-1 {
			end = l.next
		}
		if end <= from {
			continue
		}
		start := headerSize
		if from > s.base {
			off, err := l.locate(s, from)
			if err != nil {
				l.mu.RUnlock()
				return err
			}
			start = off
		}
		plan = append(plan, snap{s.path, max(s.base, from), end, s.size, start})
	}
	l.mu.RUnlock()

	for _, p := range plan {
		f, err := os.Open(p.path)
		if err != nil {
			return err
		}
		br := bufio.NewReaderSize(io.NewSectionReader(f, p.from, p.size-p.from), 64<<10)
		for want := p.base; want < p.end; want++ {
			seq, data, err := readFrame(br)
			if err == nil && seq != want {
				err = fmt.Errorf("%w: expected seq %d got %d", ErrCorrupt, want, seq)
			}
			if err != nil {
				f.Close()
				return &ScanError{Seq: want, Err: err}
			}
			if err := fn(seq, data); err != nil {
				f.Close()
				return err
			}
		}
		f.Close()
	}
	return nil
}

// ScanError reports where a scan failed.
type ScanError struct {
	Seq uint64
	Err error
}

func (e *ScanError) Error() string { return fmt.Sprintf("segstore: seq %d: %v", e.Seq, e.Err) }
func (e *ScanError) Unwrap() error { return e.Err }

// Segments describes all segments.
func (l *Log) Segments() []SegmentInfo {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]SegmentInfo, 0, len(l.segs))
	for _, s := range l.segs {
		out = append(out, SegmentInfo{File: filepath.Base(s.path), BaseSeq: s.base, Records: s.count, Bytes: s.size, Sealed: s.sealed, IndexEntries: len(s.index)})
	}
	return out
}

// UnsafeRewrite replaces the data of an existing record in place and
// recomputes its CRC - i.e. it simulates a capable attacker with disk access.
// The replacement must have the same length. FOR THE FORENSICS LAB ONLY.
func (l *Log) UnsafeRewrite(seq uint64, mutate func([]byte) []byte) (Position, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.find(seq)
	if s == nil {
		return Position{}, ErrNotFound
	}
	off, err := l.locate(s, seq)
	if err != nil {
		return Position{}, err
	}
	f, err := os.Open(s.path)
	if err != nil {
		return Position{}, err
	}
	_, data, err := readFrame(io.NewSectionReader(f, off, s.size-off))
	f.Close()
	if err != nil {
		return Position{}, err
	}
	nd := mutate(append([]byte(nil), data...))
	if len(nd) != len(data) {
		return Position{}, errors.New("segstore: rewrite must preserve length")
	}
	frame := encodeFrame(seq, nd)
	if s.sealed {
		_ = os.Chmod(s.path, 0o644)
		defer os.Chmod(s.path, 0o444)
		w, err := os.OpenFile(s.path, os.O_RDWR, 0)
		if err != nil {
			return Position{}, err
		}
		defer w.Close()
		_, err = w.WriteAt(frame, off)
		return Position{Segment: filepath.Base(s.path), Offset: off, Size: len(frame)}, err
	}
	_, err = l.f.WriteAt(frame, off)
	return Position{Segment: filepath.Base(s.path), Offset: off, Size: len(frame)}, err
}

// Close releases file handles.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Sync()
		l.f.Close()
		l.idx.Close()
		l.f, l.idx = nil, nil
	}
	return nil
}

// RemoveAll deletes a (closed) log directory, clearing read-only bits first.
func RemoveAll(dir string) error {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
	return os.RemoveAll(dir)
}
