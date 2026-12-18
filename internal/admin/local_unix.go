//go:build unix

package admin

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
)

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}

func privateFile(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode().IsRegular() && owned(info) && info.Mode().Perm()&0400 != 0 && info.Sys().(*syscall.Stat_t).Nlink == 1
}

func createSecret(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}

func Listen(path string) (net.Listener, error) {
	parent, err := os.Lstat(filepath.Dir(path))
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !parent.IsDir() || !owned(parent) {
		return nil, errEndpoint
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errEndpoint
	}
	return ln, nil
}
