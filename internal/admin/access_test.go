package admin

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/achenglike/gather/internal/store"
)

func TestInitialization(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "admin")
	if err := Init(ctx, dir, filepath.Join(dir, "unsafe")); err != errToken {
		t.Fatal(err)
	}
	lock, err := store.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = Init(ctx, dir, out); err != store.ErrBusy {
		t.Fatal(err)
	}
	lock.Close()
	if err = os.WriteFile(out, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = Init(ctx, dir, out); err != errToken {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "existing" {
		t.Fatal("overwrote file")
	}
	os.Remove(out)
	db, err := store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	broken := func(*os.File, string) error { return os.ErrPermission }
	if err = initialize(ctx, db, out, broken); err != errToken {
		t.Fatal(err)
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err = db.Transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err = initialize(ctx, db, out, writeToken); err != store.ErrState {
		t.Fatal(err)
	}
	if _, err = os.Stat(out); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if _, err = readIdentity(ctx, db); err != errMissing {
		t.Fatal(err)
	}
	db.Close(true)
	if err = Init(ctx, dir, out); err != nil {
		t.Fatal(err)
	}
	if err = Init(ctx, dir, out+"2"); err != errExists {
		t.Fatal(err)
	}
	f, err := os.Open(out)
	if err != nil || !privateFile(f) {
		t.Fatal("file permissions", err)
	}
	f.Close()
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := readIdentity(ctx, db)
	token := strings.TrimSpace(string(b))
	if err != nil || !id.accepts(token) || id.accepts("") || id.accepts("other") {
		t.Fatal(err)
	}
	db.Close(true)
	data, err := os.ReadFile(filepath.Join(dir, "gather.db"))
	if err != nil || bytes.Contains(data, []byte(token)) || !bytes.Contains(data, id[:]) {
		t.Fatal("digest storage")
	}
}

func TestManagementBoundary(t *testing.T) {
	f := setup(t)
	for _, header := range []string{"Origin", "Referer", "Sec-Fetch-Site", "Authorization"} {
		req := httptest.NewRequest("POST", "/admin/v1/channels", strings.NewReader(`{"name":"blocked","endpoint":"https://example.com"}`))
		req.Header.Set("Authorization", "Bearer "+f.token)
		req.Header.Add(header, "secret-marker")
		w := httptest.NewRecorder()
		f.ServeHTTP(w, req)
		want := 403
		if header == "Authorization" {
			want = 401
		}
		if w.Code != want || w.Header().Get("Access-Control-Allow-Origin") != "" || strings.Contains(w.Body.String(), "secret-marker") || len(f.channels) != 0 {
			t.Fatal(header, w.Code)
		}
	}
}

func TestSaveNeverConnects(t *testing.T) {
	f := setup(t)
	f.network.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("unexpected DNS")
		return nil, nil
	}
	f.network.dial = func(context.Context, string, string) (net.Conn, error) { t.Fatal("unexpected dial"); return nil, nil }
	c := f.register(t)
	f.want(t, 200, "PATCH", "channels/"+c.ID, 1, `{"name":"renamed"}`)
	f.want(t, 400, "POST", "channels", 0, `{"name":"invalid","endpoint":"https://example.com/%2e%2e"}`)
}
