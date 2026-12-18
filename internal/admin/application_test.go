package admin

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"strings"
	"testing"
)

func TestApplicationIdentity(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	a := application{id: randomID(), state: "enabled"}
	token := a.issue([32]byte{1, 2, 3})
	f.apps[a.id] = a
	for _, headers := range [][]string{nil, {"Bearer " + f.token}, {"Bearer " + secretMarker}, {token}, {"Bearer " + token, "Bearer " + token}, {"Bearer " + token + "x"}} {
		if _, err := f.Authenticate(headers); err != unauthorized {
			t.Fatal("accepted invalid credentials", err)
		}
	}
	if id, err := f.Authenticate([]string{"Bearer " + token}); err != nil || id != a.id {
		t.Fatal("valid credential failed", err)
	}
	w := f.call("POST", "channels/"+c.ID+"/credentials", c.Version, `{"endpoint_version":1,"key":"`+token+`"}`)
	if w.Code != 400 || strings.Contains(w.Body.String(), token) {
		t.Fatal("application key accepted by vault")
	}
	f.token = token
	f.want(t, 401, "GET", "channels", 0, "")
	f.want(t, 401, "GET", "access-keys", 0, "")
}

type appResult struct {
	Allowed     []grant
	Excluded    map[string]string
	Version     int64
	Token       string
	Application appView
	List        []appView `json:"access_keys"`
}

func (f *fixture) app(t *testing.T, method, suffix, body string, want int) appResult {
	t.Helper()
	w := f.call(method, "access-keys"+suffix, f.revision, body)
	var result appResult
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil {
		t.Fatalf("%s %s = %d want %d", method, suffix, w.Code, want)
	}
	issue := want == 200 && method == "POST" && (suffix == "" || strings.HasSuffix(suffix, "/rotate"))
	if issue != (result.Token != "") || want == 200 && result.Version != f.revision {
		t.Fatal("unexpected token or version")
	}
	return result
}
func (f *fixture) checkToken(t *testing.T, token, id string) {
	t.Helper()
	got, err := f.Authenticate([]string{"Bearer " + token})
	if id == "" && err != unauthorized || id != "" && err != nil || got != id {
		t.Fatal("unexpected identity", err)
	}
}
func grantBody(channels ...Channel) string {
	targets := []grant{}
	for _, c := range channels {
		targets = append(targets, grant{c.ID, c.EndpointVersion})
	}
	b, _ := json.Marshal(targets)
	return `{"targets":` + string(b) + "}"
}
func TestApplicationManagement(t *testing.T) {
	f := setup(t)
	initial := f.app(t, "GET", "", "", 200)
	if len(initial.List) != 0 || initial.Version != 1 {
		t.Fatal("nonempty instance")
	}
	f.want(t, 428, "POST", "access-keys", 0, `{"name":"x"}`)
	for _, in := range []string{`{}`, `{"name":" "}`, `{"name":"a","purpose":"public"}`, `{"name":"a","name":"b"}`, `{"name":"x","targets":null}`, `{"name":"x","expires_at":"2000-01-01T00:00:00Z"}`, `{"name":"x","targets":[{"channel_id":"*","endpoint_version":1}]}`} {
		f.app(t, "POST", "", in, 400)
	}
	a := f.app(t, "POST", "", `{"name":"coding"}`, 200)
	if a.Version != 2 || a.Application.State != "enabled" || a.Application.ExpiresAt != "" || a.Application.Targets == nil || len(a.Application.Targets) != 0 {
		t.Fatal("unexpected defaults")
	}
	id := a.Application.ID
	path := "/" + id
	c := f.register(t)
	f.want(t, 409, "PATCH", "access-keys"+path, a.Version, `{"name":"stale"}`)
	f.app(t, "PATCH", path, grantBody(c, c), 400)
	stale := c
	stale.EndpointVersion++
	f.app(t, "PATCH", path, grantBody(stale), 409)
	f.app(t, "PATCH", path, `{"targets":null}`, 400)
	f.app(t, "PATCH", path, grantBody(c), 200)
	f.app(t, "PATCH", path, `{"name":"new"}`, 200)
	f.restart(t)
	v := f.app(t, "GET", path, "", 200)
	if v.Version != 5 || v.Application.Name != "new" || len(v.Application.Targets) != 1 || v.Application.Targets[0].ChannelID != c.ID {
		t.Fatal("wrong saved application")
	}
	f.checkToken(t, a.Token, id)
	if err := f.db.Transaction(t.Context(), func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM audit WHERE application=? AND token_version=1", id).Scan(&n); err != nil || n != 3 {
			t.Error("audit", n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(f.app(t, "PATCH", path, grantBody(), 200).Application.Targets) != 0 {
		t.Fatal("clear failed")
	}
}

func TestApplicationLifecycle(t *testing.T) {
	f := setup(t)
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	f.now = clock
	c := f.register(t)
	b := f.app(t, "POST", "", `{"name":"chat"}`, 200)
	a := f.app(t, "POST", "", `{"name":"coding","expires_at":"2030-01-01T00:00:01Z"}`, 200)
	id := a.Application.ID
	path := "/" + id
	f.app(t, "PATCH", path, grantBody(c), 200)
	f.app(t, "POST", path+"/disable", "", 200)
	next := f.app(t, "POST", path+"/rotate", "", 200)
	f.checkToken(t, a.Token, "")
	f.checkToken(t, next.Token, "")
	f.app(t, "POST", path+"/enable", "", 200)
	f.checkToken(t, a.Token, "")
	f.checkToken(t, next.Token, id)
	f.restart(t)
	f.now = clock
	v := f.app(t, "GET", path, "", 200).Application
	if v.Name != "coding" || v.TokenVersion != 2 || len(v.Targets) != 1 || v.ExpiresAt != a.Application.ExpiresAt {
		t.Fatal("rotation lost metadata")
	}
	now = now.Add(time.Second - time.Nanosecond)
	f.checkToken(t, a.Token, "")
	f.checkToken(t, next.Token, id)
	now = now.Add(time.Nanosecond)
	f.checkToken(t, next.Token, "")
	if f.app(t, "GET", path, "", 200).Application.State != "expired" {
		t.Fatal("not expired")
	}
	f.checkToken(t, b.Token, b.Application.ID)
	other := "/" + b.Application.ID
	f.app(t, "POST", other+"/revoke", "", 200)
	f.restart(t)
	f.now = clock
	for _, p := range []string{path, other} {
		f.app(t, "POST", p+"/enable", "", 409)
		f.app(t, "POST", p+"/rotate", "", 409)
		f.app(t, "PATCH", p, grantBody(), 409)
	}
	f.checkToken(t, b.Token, "")
	f.checkToken(t, next.Token, "")
}

func TestApplicationRedactionAndRollback(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	a := f.app(t, "POST", "", `{"name":"lost"}`, 200)
	path := "/" + f.app(t, "GET", "", "", 200).List[0].ID
	b := f.app(t, "POST", path+"/rotate", "", 200)
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	f.app(t, "POST", "", `{"name":"failed"}`, 503)
	f.app(t, "POST", path+"/rotate", "", 503)
	f.app(t, "PATCH", path, grantBody(c), 503)
	f.restart(t)
	f.checkToken(t, b.Token, a.Application.ID)
	f.checkToken(t, a.Token, "")
	if v := f.app(t, "GET", "", "", 200); len(v.List) != 1 || len(v.List[0].Targets) != 0 || v.Version != b.Version {
		t.Fatal("partial commit")
	}
	for _, token := range []string{a.Token, b.Token} {
		for _, p := range []string{"access-keys", "access-keys" + path, "recovery", "missing"} {
			body := f.call("GET", p, 0, "").Body.String()
			if strings.Contains(body, token) || strings.Contains(body, base64.StdEncoding.EncodeToString(appDigest(token))) || strings.Contains(body, "digest") {
				t.Fatal("sensitive response", p)
			}
		}
		for _, suffix := range []string{"", "-wal", "-shm"} {
			data, err := os.ReadFile(filepath.Join(f.dir, "gather.db"+suffix))
			if err != nil && !os.IsNotExist(err) || bytes.Contains(data, []byte(token)) {
				t.Fatal("storage leak", err)
			}
		}
	}
}
