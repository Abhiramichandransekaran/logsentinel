package pagestore

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
)

// File is the subset of *os.File the store uses. Every file access goes
// through it, so tests can swap in MemFS and inject crashes and bit rot.
type File interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Sync() error
	Truncate(size int64) error
	Size() (int64, error)
	Close() error
}

// FS opens the store's files (a flat directory).
type FS interface {
	Open(name string) (File, error) // creates the file if it does not exist
	Remove(name string) error
	Exists(name string) (bool, error)
	Rename(oldName, newName string) error // atomic replace; durable when it returns
}

// OSFS stores files in a real directory, using direct I/O (bypassing the
// OS page cache) where the operating system allows it.
type OSFS struct {
	dir    string
	direct atomic.Bool
}

// NewOSFS uses dir, creating it if needed.
func NewOSFS(dir string) (*OSFS, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &OSFS{dir: dir}, nil
}

// DirectIO reports whether the most recently opened file uses direct I/O.
func (f *OSFS) DirectIO() bool { return f.direct.Load() }

func (f *OSFS) Open(name string) (File, error) {
	file, direct, err := openDirect(filepath.Join(f.dir, name))
	if err != nil {
		return nil, err
	}
	f.direct.Store(direct)
	return osFile{file}, nil
}

func (f *OSFS) Remove(name string) error { return os.Remove(filepath.Join(f.dir, name)) }

// Rename atomically replaces newName with oldName, then syncs the directory
// so the rename survives a power cut (on Windows a directory cannot be
// synced; NTFS journals the rename, but it is not written through).
func (f *OSFS) Rename(oldName, newName string) error {
	if err := os.Rename(filepath.Join(f.dir, oldName), filepath.Join(f.dir, newName)); err != nil {
		return err
	}
	return syncDir(f.dir)
}

func (f *OSFS) Exists(name string) (bool, error) {
	_, err := os.Stat(filepath.Join(f.dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

type osFile struct{ *os.File }

func (f osFile) Size() (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}
