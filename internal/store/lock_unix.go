//go:build unix

package store

import (
	"golang.org/x/sys/unix"
	"os"
)

func tryLock(f *os.File) error {
	switch unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) {
	case nil:
		return nil
	case unix.EWOULDBLOCK:
		return ErrBusy
	default:
		return ErrDirectory
	}
}
