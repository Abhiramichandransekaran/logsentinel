package pagestore

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
)

// The superblock is the commit point. It has two 4096-byte slots; commit c
// is written to slot c%2, so a write that tears can only damage the slot
// that did not hold the last commit. Reading takes the valid slot with the
// highest commit number.
//
// Slot layout (big-endian): [0:4] "LSSB", [4] version, [8:16] commit,
// [16:20] epoch, [20:28] leaves, [28:36] node pages, [36:44] node records,
// [44:52] ref pages, [52:60] ref records, [60:92] root, [4092:4096] CRC32C of
// [0:4092].

const (
	superblockFile    = "superblock"
	superblockMagic   = "LSSB"
	superblockVersion = 1
)

// ErrSuperblockCorrupt means the superblock file exists but neither slot is valid.
var ErrSuperblockCorrupt = errors.New("pagestore: both superblock slots are corrupt")

// Superblock describes the last committed state of the store.
type Superblock struct {
	Commit                 uint64
	Epoch                  uint32
	Leaves                 uint64
	NodePages, NodeRecords uint64
	RefPages, RefRecords   uint64
	Root                   [32]byte
}

func encodeSuperblock(dst []byte, sb Superblock) {
	clear(dst)
	copy(dst[0:4], superblockMagic)
	dst[4] = superblockVersion
	binary.BigEndian.PutUint64(dst[8:16], sb.Commit)
	binary.BigEndian.PutUint32(dst[16:20], sb.Epoch)
	binary.BigEndian.PutUint64(dst[20:28], sb.Leaves)
	binary.BigEndian.PutUint64(dst[28:36], sb.NodePages)
	binary.BigEndian.PutUint64(dst[36:44], sb.NodeRecords)
	binary.BigEndian.PutUint64(dst[44:52], sb.RefPages)
	binary.BigEndian.PutUint64(dst[52:60], sb.RefRecords)
	copy(dst[60:92], sb.Root[:])
	binary.BigEndian.PutUint32(dst[PageSize-4:], crc32.Checksum(dst[:PageSize-4], castagnoli))
}

func decodeSuperblock(src []byte) (Superblock, error) {
	if len(src) != PageSize || string(src[0:4]) != superblockMagic || src[4] != superblockVersion ||
		binary.BigEndian.Uint32(src[PageSize-4:]) != crc32.Checksum(src[:PageSize-4], castagnoli) {
		return Superblock{}, ErrSuperblockCorrupt
	}
	sb := Superblock{
		Commit:      binary.BigEndian.Uint64(src[8:16]),
		Epoch:       binary.BigEndian.Uint32(src[16:20]),
		Leaves:      binary.BigEndian.Uint64(src[20:28]),
		NodePages:   binary.BigEndian.Uint64(src[28:36]),
		NodeRecords: binary.BigEndian.Uint64(src[36:44]),
		RefPages:    binary.BigEndian.Uint64(src[44:52]),
		RefRecords:  binary.BigEndian.Uint64(src[52:60]),
	}
	copy(sb.Root[:], src[60:92])
	return sb, nil
}

// ReadSuperblock returns the last committed state. ok is false for a new
// store (no superblock file, or one that was created but never written).
func ReadSuperblock(fs FS) (sb Superblock, ok bool, err error) {
	exists, err := fs.Exists(superblockFile)
	if err != nil || !exists {
		return Superblock{}, false, err
	}
	f, err := fs.Open(superblockFile)
	if err != nil {
		return Superblock{}, false, err
	}
	defer f.Close()
	size, err := f.Size()
	if err != nil {
		return Superblock{}, false, err
	}
	if size == 0 {
		// The file is only ever created whole (WriteSuperblock), so an
		// empty one is damage, not a new store.
		return Superblock{}, false, ErrSuperblockCorrupt
	}
	buf := AlignedBuffer(2 * PageSize)
	if _, err := f.ReadAt(buf, 0); err != nil && !errors.Is(err, io.EOF) {
		return Superblock{}, false, err
	}
	found := false
	for slot := 0; slot < 2; slot++ {
		s, err := decodeSuperblock(buf[slot*PageSize : (slot+1)*PageSize])
		if err == nil && (!found || s.Commit > sb.Commit) {
			sb, found = s, true
		}
	}
	if !found {
		return Superblock{}, false, ErrSuperblockCorrupt
	}
	return sb, true, nil
}

// WriteSuperblock writes sb into slot sb.Commit%2 and syncs it. The commit
// is durable when this returns nil.
//
// The very first superblock of a store is created whole in a temporary file
// that is synced and then renamed into place. Without that, a power cut
// during the first commit could leave a superblock file with no valid slot,
// which looks exactly like a store whose both slots rotted. With it, "no
// superblock file" means a new store, and an existing file always has a
// valid slot.
func WriteSuperblock(fs FS, sb Superblock) error {
	exists, err := fs.Exists(superblockFile)
	if err != nil {
		return err
	}
	name := superblockFile
	if !exists {
		name = superblockFile + ".tmp"
		_ = fs.Remove(name) // a leftover from an earlier failed attempt
	}
	f, err := fs.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := AlignedBuffer(2 * PageSize)
	slot := int64(sb.Commit % 2)
	encodeSuperblock(buf[slot*PageSize:(slot+1)*PageSize], sb)
	data, off := buf[slot*PageSize:(slot+1)*PageSize], slot*PageSize
	if !exists {
		data, off = buf, 0 // both slots: the chosen one, and zeros
	}
	if _, err := f.WriteAt(data, off); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if !exists {
		return fs.Rename(name, superblockFile)
	}
	return nil
}
