package admin

import (
	"database/sql"
	"strings"
	"testing"
)

func TestApplicationRestrictionFailure(t *testing.T) {
	f := setup(t)
	x, y := f.register(t), f.register(t)
	a := f.issueFor(t, "coding", x)
	path := "/" + a.Application.ID
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	w := f.call("PATCH", "access-keys"+path, f.revision, grantBody(y))
	if w.Code != 503 || !strings.Contains(w.Body.String(), "restriction_not_saved") || f.Ready() {
		t.Fatal("mixed change did not block")
	}
	before := f.recovery(t)
	f.app(t, "POST", path+"/disable", "", 503)
	f.app(t, "POST", path+"/revoke", "", 503)
	if _, err := f.Authenticate(a.headers()); err != recoveryRequired {
		t.Fatal(err)
	}
	if _, err := f.Authorize(a.headers(), Limits{}); err != recoveryRequired {
		t.Fatal(err)
	}
	if err := f.Recheck(Access{}, Target{}, Limits{}); err != recoveryRequired {
		t.Fatal(err)
	}
	f.exec(t, "DROP TRIGGER fail")
	f.confirmRecovery(t, 409, before)
	for _, suffix := range []string{"/rotate", "/enable"} {
		f.app(t, "POST", path+suffix, "", 503)
	}
	f.app(t, "POST", "", `{"name":"new"}`, 503)
	f.app(t, "PATCH", path, grantBody(y), 503)
	v := f.app(t, "GET", path, "", 200)
	if len(v.Allowed) != 0 || len(v.Application.Targets) != 1 || v.Application.Targets[0].ChannelID != x.ID {
		t.Fatal("partial change")
	}
	f.app(t, "PATCH", path, grantBody(), 200)
	f.app(t, "POST", path+"/revoke", "", 200)
	f.confirmRecovery(t, 200, f.recovery(t))
	f.checkToken(t, a.Token, "")
}

func TestApplicationOnlyRecovery(t *testing.T) {
	f := setup(t)
	a := f.app(t, "POST", "", `{"name":"app","expires_at":"2099-01-01T12:00:00+08:00"}`, 200)
	if err := f.db.Close(false); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	if f.Ready() {
		t.Fatal("unclean restart ready")
	}
	before := f.recovery(t)
	raw := f.call("GET", "recovery", 0, "").Body.String()
	if !strings.Contains(raw, a.Application.ID) || !strings.Contains(raw, `"token_version":1`) || strings.Contains(raw, a.Token) || strings.Contains(raw, "digest") {
		t.Fatal("bad recovery view")
	}
	f.restart(t)
	f.confirmRecovery(t, 409, before)
	f.exec(t, "UPDATE applications SET name='changed'")
	f.confirmRecovery(t, 409, f.recovery(t))
	f.exec(t, "UPDATE applications SET name='app'")
	f.confirmRecovery(t, 200, f.recovery(t))
	f.checkToken(t, a.Token, a.Application.ID)
}

func TestApplicationUncertainCommit(t *testing.T) {
	f := setup(t)
	a := f.app(t, "POST", "", `{"name":"app"}`, 200)
	// Defer the failure until COMMIT, after SQLite accepted the audit insert.
	f.exec(t, `CREATE TABLE bad_reference(id INTEGER REFERENCES applications(id) DEFERRABLE INITIALLY DEFERRED);
 CREATE TRIGGER fail AFTER INSERT ON audit BEGIN INSERT INTO bad_reference VALUES(0); END`)
	w := f.call("POST", "access-keys/"+a.Application.ID+"/rotate", f.revision, "")
	if w.Code != 503 || !strings.Contains(w.Body.String(), "commit_uncertain") || f.Ready() {
		t.Fatal("commit outcome", w.Code)
	}
}

// A successful channel write can make the global revision current again
// without resolving the application commit that was never published.
func TestRecoveryPreservesCommittedApplication(t *testing.T) {
	for _, action := range []string{"revoke", "rotate", "update"} {
		t.Run(action, func(t *testing.T) {
			f := setup(t)
			x, y := f.register(t), f.register(t)
			key := f.issueFor(t, "editor", x, y)
			id := key.Application.ID
			saved := f.apps[id]
			var rotated string
			switch action {
			case "revoke":
				saved.state = "revoked"
				saved.digest = nil
			case "rotate":
				rotated = saved.issue([32]byte{1})
			case "update":
				saved.targets = map[string]int64{x.ID: x.EndpointVersion}
			}
			// Simulate SQLite committing the change before losing the acknowledgement.
			if err := f.db.Transaction(t.Context(), func(tx *sql.Tx) error {
				_, err := saved.save(tx, action)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			f.block("commit_uncertain")
			f.confirmRecovery(t, 409, f.recovery(t))
			f.want(t, 200, "PATCH", "channels/"+x.ID, x.Version, `{"enabled":false}`)
			before := f.recovery(t)
			// This looks restrictive in memory but would write the old identity
			// or restore the grant for y on disk.
			f.app(t, "PATCH", "/"+id, grantBody(y), 503)
			if f.Ready() || f.revision != before.Version {
				t.Fatal("stale write was published")
			}
			f.confirmRecovery(t, 409, before)
			f.confirmRecovery(t, 409, f.recovery(t))
			f.restart(t)
			f.confirmRecovery(t, 200, f.recovery(t))
			switch action {
			case "revoke":
				f.checkToken(t, key.Token, "")
				if f.apps[id].state != "revoked" || f.apps[id].digest != nil {
					t.Fatal("revocation lost")
				}
			case "rotate":
				f.checkToken(t, key.Token, "")
				f.checkToken(t, rotated, id)
			case "update":
				f.checkToken(t, key.Token, id)
				if len(f.apps[id].targets) != 1 || f.apps[id].targets[x.ID] != x.EndpointVersion {
					t.Fatal("removed grant restored")
				}
			}
		})
	}
}
