package store

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrEngine = errors.New("sqlite_unsupported")
	ErrOpen   = errors.New("database_unavailable")
	ErrWAL    = errors.New("wal_unavailable")
)

func connect(path, mode string) (*sql.DB, error) {
	name := filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" {
		name = "/" + name
	}
	uri := url.URL{Scheme: "file", Path: name, RawQuery: url.Values{"mode": {mode}, "_pragma": {"foreign_keys(1)"}}.Encode()}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, ErrOpen
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// https://sqlite.org/wal.html#the_wal_reset_bug
func supported(v string) bool {
	fields := strings.Split(v, ".")
	if len(fields) != 3 || fields[0] != "3" {
		return false
	}
	minor, e1 := strconv.Atoi(fields[1])
	patch, e2 := strconv.Atoi(fields[2])
	if e1 != nil || e2 != nil || patch < 0 {
		return false
	}
	return minor > 51 || minor == 51 && patch >= 3 || minor == 50 && patch >= 7 || minor == 44 && patch >= 6
}

func engine(ctx context.Context, db *sql.DB) (string, error) {
	var v string
	if err := db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&v); err != nil {
		var e *sqlite.Error
		if errors.As(err, &e) {
			switch e.Code() & 0xff {
			case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB:
				return "", ErrCorrupt
			}
		}
		return "", ErrOpen
	}
	if !supported(v) {
		return "", ErrEngine
	}
	return v, nil
}

func enableWAL(ctx context.Context, db *sql.DB) error {
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		return ErrWAL
	}
	return nil
}
