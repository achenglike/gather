//go:build unix

package core

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/admin"
	"github.com/achenglike/gather/internal/store"
)

func TestManagementLifecycle(t *testing.T) {
	dir := t.TempDir()
	// Keep the name below Darwin's Unix socket path limit.
	root, err := os.MkdirTemp("/tmp", "gather-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	out := filepath.Join(root, "token")
	if err = admin.Init(t.Context(), dir, out); err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "admin.sock")
	opts := Options{AdminEndpoint: path}
	startLocal := func() (*runtime, error) {
		return startConfigured(t.Context(), local, dir, slog.New(slog.DiscardHandler), store.Open, opts)
	}
	if err = os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = startLocal(); err == nil {
		t.Fatal("replaced socket")
	}
	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Fatal("lost file")
	}
	os.Remove(path)
	if err = os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = startLocal(); err == nil {
		t.Fatal("public directory")
	}
	os.Chmod(root, 0700)
	for _, expire := range []bool{false, true, false} {
		r, err := startLocal()
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		timeout := drainTimeout
		if expire {
			timeout = 50 * time.Millisecond
		}
		done := make(chan error, 1)
		go func() { done <- r.serve(ctx, http.HandlerFunc(r.health), timeout) }()
		client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}
		for _, auth := range []string{"", "wrong", "sk-upstream", strings.TrimSpace(string(token))} {
			req, _ := http.NewRequest("GET", "http://local/admin/v1/channels", nil)
			if auth != "" {
				req.Header.Set("Authorization", "Bearer "+auth)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			want := 401
			if auth == strings.TrimSpace(string(token)) {
				want = 200
			}
			if err != nil || resp.StatusCode != want || resp.Header.Get("X-Request-ID") == "" || resp.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(data), "sk-upstream") {
				t.Fatal(resp.StatusCode, err)
			}
		}
		client.CloseIdleConnections()
		resp, err := http.Get("http://" + r.listener.Addr().String() + "/admin/v1/channels")
		if err != nil || resp.StatusCode != 404 {
			t.Fatal(err)
		}
		resp.Body.Close()
		if expire {
			for network, address := range map[string]string{"tcp": r.listener.Addr().String(), "unix": path} {
				conn, err := net.Dial(network, address)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if _, err = io.WriteString(conn, "GET / HTTP/1.1\r\nX-Incomplete: "); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		stop()
		select {
		case err := <-done:
			if expire && (err == nil || err.Error() != "drain_timeout") || !expire && err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("drain")
		}
	}
}
