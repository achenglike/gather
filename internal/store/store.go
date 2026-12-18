package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

var (
	ErrCorrupt   = errors.New("database_invalid")
	ErrVersion   = errors.New("schema_unsupported")
	ErrMigration = errors.New("migration_failed")
	ErrState     = errors.New("state_unavailable")
)

var migrations = []string{
	`CREATE TABLE runtime (
 id INTEGER PRIMARY KEY CHECK (id=1),
 running INTEGER NOT NULL CHECK (running IN (0,1))
 );
 INSERT INTO runtime VALUES(1,0);`,
	managementSchema,
	applicationSchema,
}

type Store struct {
	db      *sql.DB
	path    string
	file    os.FileInfo
	version int
	SQLite  string
	Unclean bool
}

// Open requires the caller to hold the directory lock until Close.
func Open(ctx context.Context, dir string) (*Store, error) {
	s, err := open(ctx, dir, migrations)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return s, err
}

func open(ctx context.Context, dir string, steps []string) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "gather.db")
	current, err := inspect(ctx, path, len(steps), checkIntegrity)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	db, err := connect(path, "rwc")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			db.Close()
		}
	}()
	// Opening a fresh database creates an empty file. Finish writing its
	// SQLite header before honoring cancellation, or preflight on the next
	// launch would mistake our own half-created file for a truncated database.
	initCtx := ctx
	if current == 0 {
		initCtx = context.WithoutCancel(ctx)
	}
	v, err := engine(initCtx, db)
	if err != nil {
		return nil, err
	}
	if err = enableWAL(initCtx, db); err != nil {
		return nil, err
	}
	for i := current; i < len(steps); i++ {
		if err = migrate(ctx, db, i+1, steps[i]); err != nil {
			return nil, err
		}
	}
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() {
		return nil, ErrOpen
	}
	s := &Store{db: db, path: path, file: file, version: len(steps), SQLite: v}
	if err = s.mark(ctx, true); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// inspect opens only an existing database, without applying migrations.
func inspect(ctx context.Context, path string, latest int, check func(context.Context, *sql.DB, int) error) (int, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		// A missing main file with recovery data is not a fresh directory.
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				return 0, ErrCorrupt
			}
		}
		return 0, nil
	}
	if err != nil {
		return 0, ErrOpen
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return 0, ErrCorrupt
	}
	db, err := connect(path, "ro")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	if _, err = engine(ctx, db); err != nil {
		return 0, err
	}
	var version int
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, ErrCorrupt
	}
	if version < 0 || version > latest {
		return 0, ErrVersion
	}
	return version, check(ctx, db, version)
}

func checkIntegrity(ctx context.Context, db *sql.DB, version int) error {
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return ErrCorrupt
	}
	// A fresh file may be left at version zero by a failed first migration.
	if version == 0 {
		var count int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&count); err != nil || count != 0 {
			return ErrCorrupt
		}
	} else {
		var valid int
		if err := db.QueryRowContext(ctx, "SELECT count(*)=1 AND id=1 AND running IN (0,1) FROM runtime").Scan(&valid); err != nil || valid != 1 {
			return ErrCorrupt
		}
	}
	return nil
}

func migrate(ctx context.Context, db *sql.DB, version int, step string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return ErrMigration
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, step); err != nil {
		return ErrMigration
	}
	if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", version)); err != nil {
		return ErrMigration
	}
	if err = tx.Commit(); err != nil {
		return ErrMigration
	}
	return nil
}

// SQLite can continue reading through an open handle after a rename.
func (s *Store) sameFile() bool {
	info, err := os.Lstat(s.path)
	return err == nil && os.SameFile(s.file, info)
}

func (s *Store) Check(ctx context.Context) bool {
	if !s.sameFile() {
		return false
	}
	var version, running int
	err := s.db.QueryRowContext(ctx, "SELECT user_version, running FROM pragma_user_version, runtime WHERE id=1").Scan(&version, &running)
	return err == nil && version == s.version && running == 1
}

// Check the schema and marker in the same transaction as the write. A prior
// readiness check cannot establish that the database is still compatible.
func (s *Store) mark(ctx context.Context, running bool) error {
	if !s.sameFile() {
		return ErrState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrState
	}
	defer tx.Rollback()
	var version, previous int
	if err = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return ErrState
	}
	if version != s.version {
		return ErrVersion
	}
	if err = tx.QueryRowContext(ctx, "SELECT running FROM runtime WHERE id=1").Scan(&previous); err != nil {
		return ErrState
	}
	if previous != 0 && previous != 1 {
		return ErrState
	}
	if !running && previous != 1 {
		return ErrState
	}
	result, err := tx.ExecContext(ctx, "UPDATE runtime SET running=? WHERE id=1", running)
	if err != nil {
		return ErrState
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrState
	}
	if err = tx.Commit(); err != nil {
		return ErrState
	}
	if running {
		s.Unclean = previous == 1
	}
	return nil
}

func (s *Store) Close(clean bool) error {
	var err error
	if clean {
		err = s.mark(context.Background(), false)
	}
	if s.db.Close() != nil {
		return ErrState
	}
	return err
}
