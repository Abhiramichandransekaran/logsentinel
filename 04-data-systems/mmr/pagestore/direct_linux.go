//go:build linux

package pagestore

import (
	"errors"
	"os"
	"syscall"
)

// openDirect opens path with O_DIRECT. Some file systems (tmpfs, some
// overlay setups) refuse it with EINVAL; then the file is opened normally
// and the caller is told direct I/O is off.
func openDirect(path string) (*os.File, bool, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_DIRECT, 0o644)
	if err == nil {
		return f, true, nil
	}
	if !errors.Is(err, syscall.EINVAL) {
		return nil, false, err
	}
	f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	return f, false, err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
