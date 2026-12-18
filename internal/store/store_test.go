package store

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gather.db")
	if err := os.WriteFile(path+"-wal", []byte("orphan"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), dir); err != ErrCorrupt {
		t.Fatal("created empty database over orphan WAL", err)
	}
	if err := os.Remove(path + "-wal"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return // Windows may prevent renaming a live database.
	}
	s := start(t, dir, false)
	defer s.Close(false)
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if s.Check(t.Context()) {
		t.Fatal("ready with missing database")
	}
	if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if s.Check(t.Context()) {
		t.Fatal("ready with replaced database")
	}
	if err := os.Rename(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if !s.Check(t.Context()) {
		t.Fatal("not ready after original file restored")
	}
}

func start(t *testing.T, dir string, unclean bool) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Unclean != unclean || !s.Check(t.Context()) {
		t.Fatalf("unexpected state, unclean=%v", s.Unclean)
	}
	return s
}

func stop(t *testing.T, s *Store, clean bool) {
	t.Helper()
	if err := s.Close(clean); err != nil {
		t.Fatal(err)
	}
}

func TestPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, sql string
		want      error
	}{
		{"garbage", "", ErrCorrupt},
		{"future", "PRAGMA user_version=99", ErrVersion},
		{"other", "CREATE TABLE other(x)", ErrCorrupt},
		{"missing marker", "PRAGMA user_version=1", ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "gather.db")
			if tc.sql == "" {
				if err := os.WriteFile(path, []byte("not sqlite"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := connect(path, "rwc")
				if err != nil {
					t.Fatal(err)
				}
				if _, err = db.Exec(tc.sql); err != nil {
					t.Fatal(err)
				}
				if err = db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = Open(t.Context(), dir); err != tc.want {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("database changed")
			}
		})
	}
}

func TestMigrationRollback(t *testing.T) {
	dir := t.TempDir()
	bad := "CREATE TABLE partial(x); INSERT INTO missing VALUES(1)"
	if _, err := open(t.Context(), dir, []string{migrations[0], bad}); err != ErrMigration {
		t.Fatal(err)
	}
	s := start(t, dir, false)
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_schema WHERE name='partial'").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial migration", err, count)
	}
	stop(t, s, true)
	fixed, err := open(t.Context(), dir, []string{"INVALID IF REPLAYED", "INVALID IF REPLAYED", "INVALID IF REPLAYED", "CREATE TABLE partial(x)"})
	if err != nil {
		t.Fatal(err)
	}
	var v int
	if err = fixed.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 4 {
		t.Fatal(v, err)
	}
	stop(t, fixed, true)
}

func TestRestartAndBackup(t *testing.T) {
	dir := t.TempDir()
	s := start(t, dir, false)
	if _, err := s.db.Exec("CREATE TABLE keep(x); INSERT INTO keep VALUES(42)"); err != nil {
		t.Fatal(err)
	}
	stop(t, s, true)
	backup := t.TempDir()
	if err := os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	stop(t, start(t, dir, false), false)
	stop(t, start(t, dir, true), true)
	restored := t.TempDir()
	if err := os.CopyFS(restored, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, restored} {
		s := start(t, d, false)
		var x int
		if err := s.db.QueryRow("SELECT x FROM keep").Scan(&x); err != nil || x != 42 {
			t.Fatal(x, err)
		}
		if _, err := s.db.Exec("PRAGMA query_only=ON"); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(true); err != ErrState {
			t.Fatal("failed write reported clean", err)
		}
		stop(t, start(t, d, true), true)
	}
}

func TestCloseRejectsChangedState(t *testing.T) {
	for _, tc := range []struct {
		name, change     string
		version, running int
		want             error
	}{
		{"schema", "PRAGMA user_version=99", 99, 1, ErrVersion},
		{"marker", "UPDATE runtime SET running=0", len(migrations), 0, ErrState},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := start(t, t.TempDir(), false)
			other, err := connect(s.path, "rw")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if _, err := other.Exec(tc.change); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(true); err != tc.want {
				t.Errorf("close = %v, want %v", err, tc.want)
			}
			var version, running int
			if err := other.QueryRow("SELECT user_version, running FROM pragma_user_version, runtime").Scan(&version, &running); err != nil {
				t.Fatal(err)
			}
			if version != tc.version || running != tc.running {
				t.Fatalf("unexpected write during close: version=%d running=%d", version, running)
			}
		})
	}
}

func TestV1UpgradeAndRollback(t *testing.T) {
	dir := t.TempDir()
	v1 := []string{"CREATE TABLE runtime(id INTEGER PRIMARY KEY CHECK(id=1),running INTEGER NOT NULL CHECK(running IN (0,1))); INSERT INTO runtime VALUES(1,0);"}
	old, err := open(t.Context(), dir, v1)
	if err != nil {
		t.Fatal(err)
	}
	stop(t, old, true)
	backup := t.TempDir()
	if err = os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		s := start(t, dir, false)
		var n int
		if err = s.db.QueryRow("SELECT (SELECT count(*) FROM admin)+(SELECT count(*) FROM channels)+(SELECT count(*) FROM credentials)+(SELECT count(*) FROM audit)").Scan(&n); err != nil || n != 0 || s.version != 3 {
			t.Fatal(n, err, s.version)
		}
		stop(t, s, true)
	}
	if _, err = open(t.Context(), dir, v1); err != ErrVersion {
		t.Fatal(err)
	}
	restored := t.TempDir()
	if err = os.CopyFS(restored, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	old, err = open(t.Context(), restored, v1)
	if err != nil {
		t.Fatal(err)
	}
	stop(t, old, true)
}

func TestV2UpgradeAndRollback(t *testing.T) {
	dir := t.TempDir()
	old, err := open(t.Context(), dir, migrations[:2])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = old.db.Exec(`INSERT INTO admin VALUES(1,zeroblob(32));
 INSERT INTO channels VALUES('a','A','acct','https://example.org',1,'pending',1,0,'none','',1);
 INSERT INTO audit(action,channel) VALUES('create','a')`); err != nil {
		t.Fatal(err)
	}
	stop(t, old, true)
	backup := t.TempDir()
	if err = os.CopyFS(backup, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if len(migrations) < 3 {
		t.Fatal("missing v3")
	}
	bad := append([]string(nil), migrations[:3]...)
	bad[2] += " INSERT INTO missing VALUES(1)"
	if _, err = open(t.Context(), dir, bad); err != ErrMigration {
		t.Fatal(err)
	}
	for range 2 {
		s := start(t, dir, false)
		var n int
		err = s.db.QueryRow(`SELECT count(*) FROM admin, channels JOIN audit ON audit.channel=channels.id WHERE audit.application='' AND audit.token_version=0 AND NOT EXISTS(SELECT 1 FROM applications) AND NOT EXISTS(SELECT 1 FROM app_targets)`).Scan(&n)
		if err != nil || n != 1 || s.version != 3 {
			t.Fatal(n, err, s.version)
		}
		stop(t, s, true)
	}
	if _, err = open(t.Context(), dir, migrations[:2]); err != ErrVersion {
		t.Fatal(err)
	}
	restored := t.TempDir()
	if err = os.CopyFS(restored, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	old, err = open(t.Context(), restored, migrations[:2])
	if err != nil {
		t.Fatal(err)
	}
	stop(t, old, true)
}
