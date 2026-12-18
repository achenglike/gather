package store

import (
	"context"
	"database/sql"
	"path/filepath"
)

// Endpoint and permission fields change together with the channel revision.
// Each credential retains its original endpoint revision even after a move.
const managementSchema = `
CREATE TABLE admin (
 id INTEGER PRIMARY KEY CHECK(id=1),
 digest BLOB NOT NULL CHECK(length(digest)=32)
);
CREATE TABLE channels (
 id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, account TEXT NOT NULL,
 endpoint TEXT NOT NULL, endpoint_version INTEGER NOT NULL,
 trust TEXT NOT NULL, enabled INTEGER NOT NULL, probe INTEGER NOT NULL,
 business TEXT NOT NULL, private_ip TEXT NOT NULL,
 version INTEGER NOT NULL
);
CREATE TABLE credentials (
 channel TEXT NOT NULL, version INTEGER NOT NULL, endpoint_version INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('candidate','active','revoked')),
 algorithm TEXT NOT NULL, wrapped_key BLOB, ciphertext BLOB,
 checked_at INTEGER NOT NULL DEFAULT 0, checked_version INTEGER NOT NULL DEFAULT 0,
 result TEXT NOT NULL DEFAULT '', models INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(channel,version)
);
CREATE UNIQUE INDEX one_active ON credentials(channel) WHERE state='active';
CREATE TABLE audit (
 revision INTEGER PRIMARY KEY, created INTEGER NOT NULL DEFAULT (unixepoch()),
 action TEXT NOT NULL, channel TEXT NOT NULL DEFAULT '',
 version INTEGER NOT NULL DEFAULT 0, credential INTEGER NOT NULL DEFAULT 0
);`

// Transaction runs a short local operation against the same single connection
// as the runtime marker. Callers must not perform network I/O in the callback.
func (s *Store) Transaction(ctx context.Context, fn func(*sql.Tx) error) error {
	if !s.sameFile() {
		return ErrState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrState
	}
	defer tx.Rollback()
	var v, running int
	if err = tx.QueryRow("SELECT user_version,running FROM pragma_user_version,runtime WHERE id=1").Scan(&v, &running); err != nil || v != s.version || running != 1 {
		return ErrState
	}
	if err = fn(tx); err != nil {
		return err
	}
	if !s.sameFile() || tx.Commit() != nil {
		return ErrState
	}
	return nil
}

// Grants retain the endpoint version the administrator actually approved.
const applicationSchema = `
CREATE TABLE applications (
 id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('enabled','disabled','revoked')),
 expires_at TEXT NOT NULL, token_version INTEGER NOT NULL CHECK(token_version>0),
 digest BLOB,
 CHECK((state='revoked' AND digest IS NULL) OR
       (state!='revoked' AND digest IS NOT NULL AND length(digest)=32))
);
CREATE TABLE app_targets (
 application TEXT NOT NULL REFERENCES applications(id),
 channel TEXT NOT NULL REFERENCES channels(id),
 endpoint_version INTEGER NOT NULL CHECK(endpoint_version>0),
 PRIMARY KEY(application,channel)
);
ALTER TABLE audit ADD COLUMN application TEXT NOT NULL DEFAULT '';
ALTER TABLE audit ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0;`

// ChannelEndpointVersions reads only the identifiers needed for startup
// validation. The caller holds the directory lock through Open.
func ChannelEndpointVersions(ctx context.Context, dir string) (map[string]int64, error) {
	versions := make(map[string]int64)
	_, err := inspect(ctx, filepath.Join(dir, "gather.db"), len(migrations), func(ctx context.Context, db *sql.DB, version int) error {
		if version < 2 { // Channels were introduced in schema version 2.
			return nil
		}
		rows, err := db.QueryContext(ctx, "SELECT id, endpoint_version FROM channels")
		if err != nil {
			return ErrCorrupt
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var v int64
			if rows.Scan(&id, &v) != nil {
				return ErrCorrupt
			}
			versions[id] = v
		}
		if rows.Err() != nil {
			return ErrCorrupt
		}
		return nil
	})
	return versions, err
}
