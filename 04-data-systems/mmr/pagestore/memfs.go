package pagestore

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
)

// ErrCrashed is returned by every MemFS operation after the crash point set
// with CrashAfter, until Crash is called.
var ErrCrashed = errors.New("pagestore: simulated crash")

const sectorSize = 512

// MemFS is an in-memory FS for fault-injection tests. It tracks, per file,
// what is durable (synced) and what was written since the last Sync, so a
// simulated power loss can keep, drop or tear each unsynced write at
// 512-byte sector granularity, the way a real disk can.
type MemFS struct {
	mu      sync.Mutex
	files   map[string]*memFile
	ops     int // mutating calls so far
	crashAt int // -1: never
	crashed bool
}

type memFile struct {
	durable []byte
	cur     []byte
	pending []memOp
}

type memOp struct {
	truncate bool
	off      int64
	data     []byte // write
	size     int64  // truncate
}

// NewMemFS returns an empty in-memory file system.
func NewMemFS() *MemFS { return &MemFS{files: map[string]*memFile{}, crashAt: -1} }

// CrashAfter makes the store "lose power" after n more mutating calls
// (WriteAt, Sync, Truncate): that call and every later one return ErrCrashed.
func (m *MemFS) CrashAfter(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.crashAt = m.ops + n
}

// Crash materialises a power loss: for every file, each write since its last
// Sync is kept, dropped, or torn sector by sector (rng decides). Afterwards
// the file system works again, as after a reboot.
func (m *MemFS) Crash(rng *rand.Rand) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Sorted, not map order: the same seed must spend its random numbers on
	// the same files in the same order (deterministic simulation).
	names := make([]string, 0, len(m.files))
	for n := range m.files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		f := m.files[name]
		res := slices.Clone(f.durable)
		for _, op := range f.pending {
			if op.truncate {
				if rng.IntN(2) == 0 {
					res = resize(res, op.size)
				}
				continue
			}
			switch rng.IntN(3) {
			case 0: // lost
			case 1: // fully written
				res = writeInto(res, op.data, op.off)
			case 2: // torn: every sector independently old or new
				for s := op.off / sectorSize * sectorSize; s < op.off+int64(len(op.data)); s += sectorSize {
					if rng.IntN(2) == 0 {
						continue
					}
					lo, hi := max(s, op.off), min(s+sectorSize, op.off+int64(len(op.data)))
					res = writeInto(res, op.data[lo-op.off:hi-op.off], lo)
				}
			}
		}
		f.durable, f.cur, f.pending = res, slices.Clone(res), nil
	}
	m.crashAt, m.crashed = -1, false
}

// FlipBit flips one bit of a file's durable content (simulated bit rot).
func (m *MemFS) FlipBit(name string, off int64, bit uint) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[name]
	if f == nil || off >= int64(len(f.durable)) {
		panic(fmt.Sprintf("memfs: FlipBit: %q has no durable byte at offset %d", name, off))
	}
	f.durable[off] ^= 1 << bit
	if off < int64(len(f.cur)) {
		f.cur[off] ^= 1 << bit
	}
}

// Files lists the file names (for tests that pick a file to damage).
func (m *MemFS) Files() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.files {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (m *MemFS) Open(name string) (File, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.crashed {
		return nil, ErrCrashed
	}
	if m.files[name] == nil {
		m.files[name] = &memFile{}
	}
	return &memHandle{fs: m, name: name}, nil
}

func (m *MemFS) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.crashed {
		return ErrCrashed
	}
	delete(m.files, name)
	return nil
}

func (m *MemFS) Exists(name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.crashed {
		return false, ErrCrashed
	}
	_, ok := m.files[name]
	return ok, nil
}

// mutate counts a mutating call and trips the crash point.
func (m *MemFS) mutate() error {
	if m.crashed {
		return ErrCrashed
	}
	if m.crashAt >= 0 && m.ops >= m.crashAt {
		m.crashed = true
		return ErrCrashed
	}
	m.ops++
	return nil
}

type memHandle struct {
	fs   *MemFS
	name string
}

func (h *memHandle) file() *memFile {
	f := h.fs.files[h.name]
	if f == nil { // removed while open: behave like an empty file
		f = &memFile{}
		h.fs.files[h.name] = f
	}
	return f
}

func (h *memHandle) ReadAt(p []byte, off int64) (int, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if h.fs.crashed {
		return 0, ErrCrashed
	}
	cur := h.file().cur
	if off >= int64(len(cur)) {
		return 0, io.EOF
	}
	n := copy(p, cur[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (h *memHandle) WriteAt(p []byte, off int64) (int, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if err := h.fs.mutate(); err != nil {
		return 0, err
	}
	f := h.file()
	f.cur = writeInto(f.cur, p, off)
	f.pending = append(f.pending, memOp{off: off, data: slices.Clone(p)})
	return len(p), nil
}

func (h *memHandle) Sync() error {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if err := h.fs.mutate(); err != nil {
		return err
	}
	f := h.file()
	f.durable, f.pending = slices.Clone(f.cur), nil
	return nil
}

func (h *memHandle) Truncate(size int64) error {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if err := h.fs.mutate(); err != nil {
		return err
	}
	f := h.file()
	f.cur = resize(f.cur, size)
	f.pending = append(f.pending, memOp{truncate: true, size: size})
	return nil
}

func (h *memHandle) Size() (int64, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if h.fs.crashed {
		return 0, ErrCrashed
	}
	return int64(len(h.file().cur)), nil
}

func (h *memHandle) Close() error { return nil }

func writeInto(b, p []byte, off int64) []byte {
	if end := off + int64(len(p)); end > int64(len(b)) {
		b = resize(b, end)
	}
	copy(b[off:], p)
	return b
}

func resize(b []byte, size int64) []byte {
	if size <= int64(len(b)) {
		return b[:size]
	}
	return append(b, make([]byte, size-int64(len(b)))...)
}

// Rename moves a file's content to a new name, atomically and durably (as a
// rename followed by a directory sync would on a real disk). Unsynced writes
// of the source stay unsynced under the new name.
func (m *MemFS) Rename(oldName, newName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.mutate(); err != nil {
		return err
	}
	f, ok := m.files[oldName]
	if !ok {
		return fmt.Errorf("memfs: rename %q: no such file", oldName)
	}
	m.files[newName] = f
	delete(m.files, oldName)
	return nil
}
