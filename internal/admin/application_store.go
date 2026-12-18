package admin

import (
	"context"
	"database/sql"
	"reflect"
	"time"

	"github.com/achenglike/gather/internal/store"
)

// An empty ID loads the full snapshot for startup and recovery.
func loadApplications(tx *sql.Tx, channels map[string]Channel, onlyID string) (map[string]application, error) {
	appQuery := "SELECT id,name,state,expires_at,token_version,digest FROM applications"
	grantQuery := "SELECT application,channel,endpoint_version FROM app_targets"
	var args []any
	if onlyID != "" {
		appQuery += " WHERE id=?"
		grantQuery += " WHERE application=?"
		args = []any{onlyID}
	}
	apps := make(map[string]application)
	rows, err := tx.Query(appQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a application
		var expires string
		if err := rows.Scan(&a.id, &a.name, &a.state, &expires, &a.tokenVersion, &a.digest); err != nil {
			return nil, err
		}
		if len(a.id) != appIDLength || !validName(a.name) || (a.state != "revoked" && len(a.digest) != 32) {
			return nil, store.ErrState
		}
		if expires != "" {
			a.expires, err = time.Parse(time.RFC3339Nano, expires)
			if err != nil || a.expires.IsZero() {
				return nil, store.ErrState
			}
		}
		a.targets = make(map[string]int64)
		apps[a.id] = a
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	grants, err := tx.Query(grantQuery, args...)
	if err != nil {
		return nil, err
	}
	defer grants.Close()
	for grants.Next() {
		var app, id string
		var version int64
		if err := grants.Scan(&app, &id, &version); err != nil {
			return nil, err
		}
		// An older grant is intentionally retained for the administrator to review.
		if apps[app].targets == nil || version < 1 || version > channels[id].EndpointVersion {
			return nil, store.ErrState
		}
		apps[app].targets[id] = version
	}
	return apps, grants.Err()
}

func (a application) expiry() string {
	if a.expires.IsZero() {
		return ""
	}
	return a.expires.UTC().Format(time.RFC3339Nano)
}

func (a application) save(tx *sql.Tx, action string) (int64, error) {
	if action == "create" {
		_, err := tx.Exec("INSERT INTO applications(id,name,state,expires_at,token_version,digest) VALUES(?,?,?,?,?,?)", a.id, a.name, a.state, a.expiry(), a.tokenVersion, a.digest)
		if err != nil {
			return 0, err
		}
	} else {
		res, err := tx.Exec("UPDATE applications SET name=?,state=?,token_version=?,digest=? WHERE id=?", a.name, a.state, a.tokenVersion, a.digest, a.id)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return 0, store.ErrState
		}
	}
	if action == "create" || action == "update" {
		if _, err := tx.Exec("DELETE FROM app_targets WHERE application=?", a.id); err != nil {
			return 0, err
		}
		for id, version := range a.targets {
			if _, err := tx.Exec("INSERT INTO app_targets(application,channel,endpoint_version) VALUES(?,?,?)", a.id, id, version); err != nil {
				return 0, err
			}
		}
	}
	res, err := tx.Exec("INSERT INTO audit(action,application,token_version) VALUES(?,?,?)", "app_"+action, a.id, a.tokenVersion)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Caller holds mu until the committed state or the recovery block is visible.
func (s *Service) commitApplication(ctx context.Context, a application, action string, restrict bool) error {
	var revision int64
	err := s.db.Transaction(ctx, func(tx *sql.Tx) error {
		// An uncertain commit may have advanced the database while the
		// in-memory view is still blocked. Never overwrite a newer revocation.
		var current int64
		if err := tx.QueryRow("SELECT coalesce(max(revision),0) FROM audit").Scan(&current); err != nil {
			return err
		}
		if current != s.revision {
			return conflict
		}
		// An unrelated channel commit can bring the global revision back
		// in sync while this application is still stale. Compare the full
		// previous record and its grants in this same write transaction.
		if action != "create" {
			stored, err := loadApplications(tx, s.channels, a.id)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(stored[a.id], s.apps[a.id]) {
				return conflict
			}
		}
		var err error
		revision, err = a.save(tx, action)
		return err
	})
	if err != nil {
		// A failure after the audit insert may have occurred at commit.
		if revision != 0 || err == conflict {
			s.block("commit_uncertain")
			return problem{503, s.reason}
		}
		if restrict {
			s.block("restriction_not_saved")
			return problem{503, s.reason}
		}
		return err
	}
	s.recordAppChange(a, revision)
	s.apps[a.id] = a
	s.revision = revision
	return nil
}
