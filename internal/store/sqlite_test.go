package store

import (
	"path/filepath"
	"testing"
)

func TestSQLite(t *testing.T) {
	for _, v := range []string{"3.51.2", "3.50.6", "3.44.5", "3.51", "3.9.9", "invalid"} {
		if supported(v) {
			t.Fatal("accepted", v)
		}
	}
	for _, v := range []string{"3.51.3", "3.50.7", "3.44.6", "3.52.0"} {
		if !supported(v) {
			t.Fatal("refused", v)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "store #%.db")
	db, err := connect(path, "rwc")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	v, err := engine(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("SQLite", v)
	if db.Stats().MaxOpenConnections != 1 {
		t.Fatal("connection limit")
	}
	if err = enableWAL(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	var journal string
	if err = db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		t.Fatal(journal, err)
	}
	ro, err := connect(path, "ro")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err = ro.Ping(); err != nil {
		t.Fatal(err)
	}
	if _, err = ro.Exec("CREATE TABLE forbidden(x)"); err == nil {
		t.Fatal("read-only connection accepted write")
	}
}
