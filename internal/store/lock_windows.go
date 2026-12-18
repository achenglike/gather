package store

import (
	"golang.org/x/sys/windows"
	"os"
)

func tryLock(f *os.File) error {
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	switch windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &windows.Overlapped{}) {
	case nil:
		return nil
	case windows.ERROR_LOCK_VIOLATION:
		return ErrBusy
	default:
		return ErrDirectory
	}
}
