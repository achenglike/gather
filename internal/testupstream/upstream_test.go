package testupstream

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

func wait(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture stalled")
	}
}

func TestResponses(t *testing.T) {
	for _, mode := range []Mode{Success, Limited, BrokenStream} {
		u := New(mode)
		t.Cleanup(u.Close)
		c := u.Client()
		c.Timeout = 3 * time.Second
		resp, err := c.Post(u.URL, "text/plain", strings.NewReader("synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		wait(t, u.Finished)
		if u.Received.Load() != 1 {
			t.Fatal("unexpected request count")
		}
		wait(t, u.FirstWrite)
		if string(<-u.Body) != "synthetic" || (<-u.Headers).Get("Content-Type") != "text/plain" {
			t.Fatal("incorrect first request")
		}
		if u.Bytes.Load() != int64(len("synthetic")) {
			t.Fatal("unexpected request bytes", u.Bytes.Load())
		}
		switch mode {
		case Success:
			if err != nil || resp.StatusCode != 200 || string(b) != "ok" || u.Completed.Load() != 1 {
				t.Fatal(resp, b, err)
			}
		case Limited:
			if err != nil || resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "2" || u.Completed.Load() != 0 {
				t.Fatal(resp, err)
			}
		case BrokenStream:
			if resp.StatusCode != 200 || string(b) != "data: first\n\n" || !errors.Is(err, io.ErrUnexpectedEOF) || u.Completed.Load() != 0 {
				t.Fatal(resp, string(b), err)
			}
		}
		addr := u.Listener.Addr().String()
		u.Close()
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			t.Fatal("listener still open")
		}
	}
}

func TestRefused(t *testing.T) {
	u := New(Success)
	defer u.Close()
	c := &http.Client{Transport: &http.Transport{DialContext: RefuseDial}, Timeout: time.Second}
	_, err := c.Post(u.URL, "text/plain", strings.NewReader("synthetic"))
	if !errors.Is(err, syscall.ECONNREFUSED) || u.Received.Load() != 0 || u.Completed.Load() != 0 {
		t.Fatal(err)
	}
}

func TestDelayed(t *testing.T) {
	for _, abort := range []bool{true, false} {
		u := New(Delayed)
		t.Cleanup(u.Close)
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		req, err := http.NewRequestWithContext(ctx, "POST", u.URL, strings.NewReader("synthetic"))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			resp, err := u.Client().Do(req)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			result <- err
		}()
		wait(t, u.Accepted)
		if u.Received.Load() != 1 || u.Completed.Load() != 0 {
			cancel()
			t.Fatal("premature completion")
		}
		if abort {
			cancel()
		} else {
			u.Release()
		}
		wait(t, u.Finished)
		err = <-result
		cancel()
		if abort {
			if !errors.Is(err, context.Canceled) || u.Completed.Load() != 0 {
				t.Fatal(err)
			}
		} else if err != nil || u.Completed.Load() != 1 {
			t.Fatal(err)
		}
	}
}
