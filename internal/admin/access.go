// Package admin implements Gather's local management boundary.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/achenglike/gather/internal/store"
)

var (
	errToken    = errors.New("token_file_unavailable")
	errExists   = errors.New("admin_exists")
	errMissing  = errors.New("admin_not_initialized")
	errEndpoint = errors.New("admin_endpoint_unavailable")
)

func digest(token string) [32]byte {
	return sha256.Sum256([]byte("gather/admin/v1\x00" + token))
}

type identity [32]byte

func (id identity) accepts(token string) bool {
	h := digest(token)
	return subtle.ConstantTimeCompare(h[:], id[:]) == 1
}

func readIdentity(ctx context.Context, db *store.Store) (id identity, err error) {
	err = db.Transaction(ctx, func(tx *sql.Tx) error {
		var b []byte
		err := tx.QueryRow("SELECT digest FROM admin WHERE id=1").Scan(&b)
		if errors.Is(err, sql.ErrNoRows) {
			return errMissing
		}
		if err != nil || len(b) != len(id) {
			return store.ErrState
		}
		copy(id[:], b)
		return nil
	})
	return
}

// Resolve aliases before comparing. The final file is created exclusively or
// opened and checked separately, never followed through a symbolic link.
func externalPath(dir, path string) (string, error) {
	base, err := os.Stat(dir)
	if err != nil || path == "" {
		return "", errToken
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", errToken
	}
	parent, err = filepath.Abs(parent)
	if err != nil {
		return "", errToken
	}
	for p := parent; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil || os.SameFile(base, info) {
			return "", errToken
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	name := filepath.Base(path)
	if name == "." || name == ".." || strings.Contains(name, ":") {
		return "", errToken
	}
	return filepath.Join(parent, name), nil
}

func Init(ctx context.Context, dir, out string) (result error) {
	lock, err := store.Lock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	path, err := externalPath(dir, out)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, dir)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(!db.Unclean); err != nil && result == nil {
			result = err
		}
	}()
	return initialize(ctx, db, path, writeToken)
}

func writeToken(f *os.File, token string) error {
	if _, err := f.WriteString(token + "\n"); err != nil {
		return errToken
	}
	return f.Sync()
}

func initialize(ctx context.Context, db *store.Store, path string, write func(*os.File, string) error) error {
	if _, err := readIdentity(ctx, db); err == nil {
		return errExists
	} else if err != errMissing {
		return err
	}
	var seed [32]byte
	rand.Read(seed[:])
	token := "gather_admin_" + base64.RawURLEncoding.EncodeToString(seed[:])
	f, err := createSecret(path)
	if err != nil {
		return errToken
	}
	info, statErr := f.Stat()
	committed := false
	defer func() {
		if !committed && info != nil {
			if current, err := os.Lstat(path); err == nil && os.SameFile(info, current) {
				os.Remove(path)
			}
		}
	}()
	valid := statErr == nil && privateFile(f) && write(f, token) == nil
	if f.Close() != nil || !valid {
		return errToken
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return errToken
	}
	h := digest(token)
	err = db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO admin VALUES(1,?)", h[:]); err != nil {
			return store.ErrState
		}
		if _, err := tx.Exec("INSERT INTO audit(action) VALUES('init')"); err != nil {
			return store.ErrState
		}
		return nil
	})
	committed = err == nil
	return err
}
