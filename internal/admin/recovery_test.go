package admin

import (
	"encoding/json"
	"net/http"
	"testing"
)

type recoverySnapshot struct {
	Version int64  `json:"version"`
	ID      string `json:"recovery_id"`
}

func (f *fixture) recovery(t *testing.T) recoverySnapshot {
	t.Helper()
	w := f.call("GET", "recovery", 0, "")
	var state recoverySnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &state) != nil || state.Version < 1 {
		t.Fatal("invalid recovery response", w.Code)
	}
	return state
}

func (f *fixture) confirmRecovery(t *testing.T, code int, state recoverySnapshot) {
	t.Helper()
	f.want(t, code, "POST", "recovery/confirm", state.Version, `{"recovery_id":"`+state.ID+`"}`)
}

func TestRecoveryRequiresLatestBlock(t *testing.T) {
	f, c := withKey(t)
	if err := f.db.Close(false); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	before := f.recovery(t)
	keys := "channels/" + c.ID + "/credentials/1/"
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	f.want(t, 503, "POST", keys+"revoke", c.Version, "")
	f.exec(t, "DROP TRIGGER fail")
	u := f.route(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	f.confirmRecovery(t, 409, before)
	f.want(t, 503, "POST", keys+"verify", c.Version, "")
	after := f.recovery(t)
	if before.Version != after.Version || before.ID == "" || before.ID == after.ID || f.Ready() {
		t.Fatal("failed revoke must invalidate prior confirmation")
	}
	f.want(t, 400, "POST", "recovery/confirm", after.Version, "")
	f.want(t, 400, "POST", "recovery/confirm", after.Version, `{}`)
	f.restart(t)
	f.confirmRecovery(t, 409, after)
	f.want(t, 503, "POST", keys+"verify", c.Version, "")
	if f.Ready() || u.Received.Load() != 0 {
		t.Fatal("old confirmation released dispatch")
	}
	current := f.recovery(t)
	f.want(t, 200, "POST", keys+"revoke", c.Version, "")
	f.confirmRecovery(t, 409, current)
	f.confirmRecovery(t, 200, f.recovery(t))
	if !f.Ready() {
		t.Fatal("recovery failed")
	}
}
