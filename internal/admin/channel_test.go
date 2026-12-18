package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/achenglike/gather/internal/store"
)

type fixture struct {
	*Service
	dir, token, master string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	dir, private := t.TempDir(), t.TempDir()
	token := filepath.Join(private, "token")
	if err := Init(t.Context(), dir, token); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(token)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{dir: dir, token: strings.TrimSpace(string(raw))}
	f.open(t)
	t.Cleanup(func() { f.db.Close(false) })
	return f
}
func (f *fixture) open(t *testing.T) {
	db, err := store.Open(t.Context(), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	// No test may fall back to the production resolver or dialer.
	outbound := network{
		lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			t.Error("unexpected DNS lookup")
			return nil, net.ErrClosed
		},
		dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("unexpected dial")
			return nil, net.ErrClosed
		},
	}
	if f.Service != nil {
		outbound = f.network
	}
	f.Service, err = newService(t.Context(), db, f.dir, f.master, true, outbound)
	if err != nil {
		t.Fatal(err)
	}
}
func (f *fixture) restart(t *testing.T) {
	if err := f.db.Close(f.Ready()); err != nil {
		t.Fatal(err)
	}
	f.open(t)
}
func (f *fixture) call(method, path string, version int64, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/admin/v1/"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.Header.Set("Cookie", "sensitive")
	if version > 0 {
		r.Header.Set("If-Match", strconv.Quote(strconv.FormatInt(version, 10)))
	}
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	return w
}
func (f *fixture) want(t *testing.T, code int, method, path string, version int64, body string) Channel {
	t.Helper()
	w := f.call(method, path, version, body)
	if w.Code != code {
		t.Fatalf("%s %s = %d want %d: %s", method, path, w.Code, code, w.Body)
	}
	var c Channel
	if code == 200 && (path != "channels" || method == "POST") {
		if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
	}
	return c
}
func (f *fixture) register(t *testing.T) Channel {
	return f.want(t, 200, "POST", "channels", 0, `{"name":"A","endpoint":"https://EXAMPLE.com/custom/v1/"}`)
}
func (f *fixture) exec(t *testing.T, statement string) {
	t.Helper()
	if err := f.db.Transaction(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec(statement); return err }); err != nil {
		t.Fatal(err)
	}
}

func TestChannels(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	path := "channels/" + c.ID
	if c.Endpoint != "https://example.com:443/custom/v1" || c.Version != 1 || c.EndpointVersion != 1 || c.Probe || c.Business != "none" || c.Trust != "pending" {
		t.Fatal(c)
	}
	f.want(t, 428, "PATCH", path, 0, `{}`)
	f.want(t, 400, "PATCH", path, 1, `{"endpoint":"http://secret"}`)
	ch := make(chan int, 2)
	for range 2 {
		go func() { ch <- f.call("PATCH", path, 1, `{"name":"B"}`).Code }()
	}
	if a, b := <-ch, <-ch; a+b != 609 || a != 200 && b != 200 {
		t.Fatal(a, b)
	}
	f.restart(t)
	saved := f.want(t, 200, "GET", path, 0, "")
	if saved.ID != c.ID || saved.Version != 2 || saved.Name != "B" {
		t.Fatal(saved)
	}
	if w := f.call("GET", "channels", 0, ""); !strings.Contains(w.Body.String(), c.ID) {
		t.Fatal(w.Body)
	}
	if err := f.db.Transaction(t.Context(), func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRow("SELECT count(*) FROM audit WHERE channel=? AND version=2", c.ID).Scan(&count); err != nil || count != 1 {
			t.Fatal(err, count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPermissions(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	path := "channels/" + c.ID
	f.want(t, 409, "PATCH", path, 1, `{"probe":true}`)
	f.want(t, 403, "PATCH", path, 1, `{"endpoint_version":1,"business":"public"}`)
	f.want(t, 403, "PATCH", path, 1, `{"endpoint_version":1,"trust":"public","business":"private"}`)
	f.want(t, 400, "PATCH", path, 1, `{"endpoint_version":1,"trust":"owned","private_ip":"127.0.0.1"}`)
	c = f.want(t, 200, "PATCH", path, 1, `{"endpoint_version":1,"trust":"owned","private_ip":"10.0.0.1","probe":true}`)
	if !c.Probe || c.Business != "none" {
		t.Fatal(c)
	}
	c = f.want(t, 200, "PATCH", path, 2, `{"endpoint":"https://other.example.com"}`)
	if c.PrivateIP != "" || c.Probe || c.Trust != "pending" || c.EndpointVersion != 2 {
		t.Fatal(c)
	}
	f.want(t, 409, "PATCH", path, 3, `{"endpoint_version":1,"probe":true}`)
	f.want(t, 200, "PATCH", path, 3, `{"endpoint_version":2,"probe":true}`)
	f.want(t, 200, "PATCH", path, 4, `{"enabled":false}`)
	c = f.want(t, 200, "PATCH", path, 5, `{"enabled":true}`)
	if c.Probe || c.Business != "none" {
		t.Fatal(c)
	}
}

func TestPersistenceFailure(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	path := "channels/" + c.ID
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	f.want(t, 503, "PATCH", path, 1, `{"endpoint_version":1,"probe":true}`)
	if !f.Ready() || f.channels[c.ID].Probe {
		t.Fatal("failed expansion")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.inflight[c.ID] = cancel
	w := f.call("PATCH", path, 1, `{"enabled":false}`)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "restriction_not_saved") || ctx.Err() == nil || f.Ready() {
		t.Fatal(w.Code, w.Body)
	}
	f.confirmRecovery(t, 503, f.recovery(t))
	f.restart(t)
	if f.Ready() {
		t.Fatal("lost block")
	}
	snapshot := f.recovery(t)
	f.want(t, 200, "PATCH", path, 1, `{"enabled":false}`)
	f.confirmRecovery(t, 409, snapshot)
	f.confirmRecovery(t, 200, f.recovery(t))
	if !f.Ready() {
		t.Fatal("not recovered")
	}
	f.restart(t)
	if f.channels[c.ID].Enabled || !f.Ready() {
		t.Fatal("recovery not saved")
	}
}
