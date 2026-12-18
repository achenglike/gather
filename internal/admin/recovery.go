package admin

import (
	"context"
	"database/sql"
	"reflect"
)

func (s *Service) block(reason string) {
	s.blocked.Store(true)
	s.reason = reason
	// A failed restriction leaves the audit revision unchanged. Invalidate
	// confirmations from earlier blocks, including those before a restart.
	s.recoveryID = randomID()
	for _, cancel := range s.inflight {
		cancel()
	}
}

func (s *Service) confirm(ctx context.Context, version int64, recoveryID string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Ready() {
		return nil, problem{409, "already_ready"}
	}
	if version != s.revision || recoveryID != s.recoveryID {
		return nil, conflict
	}
	var revision int64
	err := s.db.Transaction(ctx, func(tx *sql.Tx) error {
		channels, err := loadChannels(tx)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(channels, s.channels) {
			return conflict
		}
		apps, err := loadApplications(tx, channels, "")
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(apps, s.apps) {
			return conflict
		}
		if err := s.checkKeys(tx); err != nil {
			return err
		}
		var current int64
		if err = tx.QueryRow("SELECT coalesce(max(revision),0) FROM audit").Scan(&current); err != nil {
			return err
		}
		if current != version {
			return conflict
		}
		res, err := tx.Exec("INSERT INTO audit(action) VALUES('confirm')")
		if err != nil {
			return err
		}
		revision, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	s.revision = revision
	s.reason = ""
	s.recoveryID = ""
	s.blocked.Store(false)
	return map[string]any{"version": revision, "blocked": false}, nil
}
