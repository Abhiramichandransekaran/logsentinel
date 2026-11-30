//go:build windows

package pagestore

import (
	"os"
	"syscall"
)

const (
	fileFlagNoBuffering  = 0x20000000 // FILE_FLAG_NO_BUFFERING: bypass the system cache
	fileFlagWriteThrough = 0x80000000 // FILE_FLAG_WRITE_THROUGH: writes go to the device
)

// openDirect opens path with FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
// Windows' equivalent of O_DIRECT. Reads and writes must then be
// sector-aligned in offset, length and buffer address, which the store's
// 4096-byte pages from AlignedBuffer are.
func openDirect(path string) (*os.File, bool, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := syscall.CreateFile(p,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagNoBuffering|fileFlagWriteThrough, 0)
	if err != nil {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
		return f, false, err
	}
	return os.NewFile(uintptr(h), path), true, nil
}

// syncDir is a no-op: Windows cannot open a directory for FlushFileBuffers
// through os.Open; NTFS journals the rename itself.
func syncDir(string) error { return nil }
