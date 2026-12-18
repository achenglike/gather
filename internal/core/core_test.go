package core

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/store"
)

const local = "127.0.0.1:0"

func TestCanceledStartup(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	dir := filepath.Join(t.TempDir(), "not-started")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Run(ctx, local, dir, log); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), `"ready"`) {
		t.Errorf("canceled startup announced readiness: %s", logs.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("canceled startup created state")
	}
}

func TestCancelDuringOpen(t *testing.T) {
	for _, previousCrash := range []bool{false, true} {
		dir := t.TempDir()
		log := slog.New(slog.DiscardHandler)
		if previousCrash {
			r, err := start(t.Context(), local, dir, log, store.Open)
			if err != nil {
				t.Fatal(err)
			}
			r.listener.Close()
			if err = r.state.Close(false); err != nil {
				t.Fatal(err)
			}
			r.lock.Close()
		}
		ln, err := net.Listen("tcp4", local)
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// Stop after the running marker commits, before the first ready check.
		open := func(startCtx context.Context, dir string) (*store.Store, error) {
			s, err := store.Open(startCtx, dir)
			cancel()
			if startCtx.Err() != context.Canceled {
				t.Error("startup context was not propagated")
			}
			return s, err
		}
		if _, err = start(ctx, addr, dir, log, open); err != context.Canceled {
			t.Fatalf("start = %v, want cancellation", err)
		}
		again, err := start(t.Context(), addr, dir, log, store.Open)
		if err != nil {
			t.Fatal(err)
		}
		if again.state.Unclean != previousCrash {
			t.Error("canceled startup changed the previous shutdown marker")
		}
		if err = again.serve(ctx, http.HandlerFunc(again.health), drainTimeout); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIncompleteHealthRequest(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	r, err := start(t.Context(), local, t.TempDir(), slog.New(slog.DiscardHandler), store.Open)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.serve(ctx, http.HandlerFunc(r.health), drainTimeout) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	conn, err := net.DialTimeout("tcp4", r.listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(conn, "GET /livez HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx"); err != nil {
		t.Fatal(err)
	}
	// The server must retire the connection without waiting for a stop signal.
	if _, err = io.Copy(io.Discard, conn); err != nil {
		t.Fatalf("incomplete request did not close cleanly: %v", err)
	}
}

func TestStartupFailure(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp4", local)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	log := slog.New(slog.DiscardHandler)
	if err := Run(t.Context(), addr, dir, log); err == nil || err.Error() != "port_in_use" {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "gather.db")); !os.IsNotExist(err) {
		t.Fatal("migration before bind")
	}
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
	fail := func(context.Context, string) (*store.Store, error) { return nil, store.ErrMigration }
	if _, err = start(t.Context(), addr, dir, log, fail); err != store.ErrMigration {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gather.db")
	if err = os.WriteFile(path, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = Run(t.Context(), addr, dir, log); err != store.ErrCorrupt {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r, err := start(t.Context(), addr, dir, log, store.Open)
	if err != nil {
		t.Fatal(err)
	}
	if err = Run(t.Context(), local, dir, log); err != store.ErrBusy {
		t.Fatal(err)
	}
	if !r.check(t.Context()) {
		t.Fatal("first instance affected")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = r.serve(ctx, http.HandlerFunc(r.health), drainTimeout); err != nil {
		t.Fatal(err)
	}
}

func TestReadiness(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	r, err := start(t.Context(), local, dir, slog.New(slog.NewJSONHandler(&logs, nil)), store.Open)
	if err != nil {
		t.Fatal(err)
	}
	defer r.lock.Close()
	defer r.listener.Close()
	defer r.state.Close(false)
	db, err := sql.Open("sqlite", filepath.Join(dir, "gather.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	check := func(path string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		r.health(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status {
			t.Fatalf("%s got %d expected %d", path, w.Code, status)
		}
	}
	check("/v1/models", 404)
	check("/livez", 200)
	check("/readyz", 200)
	for _, q := range []string{"PRAGMA user_version=9", "PRAGMA user_version=3", "UPDATE runtime SET running=0", "UPDATE runtime SET running=1"} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
		check("/livez", 200)
		if q == "PRAGMA user_version=3" || q == "UPDATE runtime SET running=1" {
			check("/readyz", 200)
		} else {
			check("/readyz", 503)
		}
	}
	if strings.Count(logs.String(), "state_failed") != 2 || strings.Count(logs.String(), "state_restored") != 2 {
		t.Fatal(logs.String())
	}
}

func TestDrain(t *testing.T) {
	if drainTimeout != 10*time.Second {
		t.Fatal(drainTimeout)
	}
	for _, expire := range []bool{false, true} {
		name := "complete"
		if expire {
			name = "expire"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dir := t.TempDir()
			var logs bytes.Buffer
			log := slog.New(slog.NewJSONHandler(&logs, nil))
			r, err := start(t.Context(), local, dir, log, store.Open)
			if err != nil {
				t.Fatal(err)
			}
			addr := r.listener.Addr().String()
			entered, release := make(chan struct{}), make(chan struct{})
			canceled := make(chan bool, 1)
			h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				close(entered)
				select {
				case <-req.Context().Done():
					canceled <- true
				case <-release:
					io.WriteString(w, "done")
					canceled <- false
				}
			})
			deadline := drainTimeout
			if expire {
				deadline = 30 * time.Millisecond
			}
			signal, stop := context.WithCancel(ctx)
			defer stop()
			done := make(chan error, 1)
			go func() { done <- r.serve(signal, h, deadline) }()
			result := make(chan string, 1)
			go func() {
				req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr, nil)
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					result <- ""
					return
				}
				defer res.Body.Close()
				b, _ := io.ReadAll(res.Body)
				result <- string(b)
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("request never arrived")
			}
			stop()
			for !r.draining.Load() {
				if ctx.Err() != nil {
					t.Fatal("not draining")
				}
				time.Sleep(time.Millisecond)
			}
			w := httptest.NewRecorder()
			r.health(w, httptest.NewRequest("GET", "/readyz", nil))
			if w.Code != 503 {
				t.Fatal(w.Code)
			}
			if !expire {
				close(release)
			}
			select {
			case err = <-done:
			case <-ctx.Done():
				t.Fatal("shutdown hung")
			}
			if expire {
				if err == nil || err.Error() != "drain_timeout" {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-canceled:
				if got != expire {
					t.Fatal("incorrect cancellation")
				}
			case <-ctx.Done():
				t.Fatal("request hung")
			}
			if got := <-result; !expire && got != "done" {
				t.Fatal(got)
			}
			again, err := start(t.Context(), addr, dir, log, store.Open)
			if err != nil {
				t.Fatal(err)
			}
			if again.state.Unclean != expire || strings.Contains(logs.String(), "unclean_shutdown") != expire {
				t.Fatal(logs.String())
			}
			if err = again.serve(signal, http.HandlerFunc(again.health), drainTimeout); err != nil {
				t.Fatal(err)
			}
		})
	}
}
