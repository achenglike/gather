package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

var (
	ErrDirectory = errors.New("directory_unavailable")
	ErrBusy      = errors.New("directory_busy")
)

// Lock returns an open handle. Close it after closing SQLite. Never unlink
// the lock file: another process may already hold a handle to its inode.
func Lock(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, ErrDirectory
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0200 == 0 {
		return nil, ErrDirectory
	}
	f, err := os.OpenFile(filepath.Join(dir, "gather.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrDirectory
	}
	if err = tryLock(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
