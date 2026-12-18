// Package testupstream provides loopback-only fault fixtures for tests.
package testupstream

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"syscall"
)

type Mode int

const (
	Success Mode = iota
	Limited
	Delayed
	BrokenStream
)

type Upstream struct {
	*httptest.Server
	Received  atomic.Int64
	Completed atomic.Int64

	// Accepted and Finished track the first request; counters cover all requests.
	Accepted    chan struct{}
	Finished    chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
	closed      chan struct{}
	closeOnce   sync.Once
}

func New(mode Mode) *Upstream {
	u := &Upstream{Accepted: make(chan struct{}), Finished: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		if u.Received.Add(1) == 1 {
			close(u.Accepted)
			defer close(u.Finished)
		}
		switch mode {
		case Limited:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case Delayed:
			select {
			case <-r.Context().Done():
				return
			case <-u.closed:
				return
			case <-u.release:
			}
		case BrokenStream:
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			// Drop the HTTP connection without even the final chunk.
			panic(http.ErrAbortHandler)
		}
		if _, err := io.WriteString(w, "ok"); err == nil {
			u.Completed.Add(1)
		}
	}))
	return u
}

func (u *Upstream) Release() { u.releaseOnce.Do(func() { close(u.release) }) }

func (u *Upstream) Close() {
	u.closeOnce.Do(func() { close(u.closed); u.Server.Close() })
}

// RefuseDial can be assigned to http.Transport.DialContext. It never opens a socket.
func RefuseDial(_ context.Context, network, addr string) (net.Conn, error) {
	return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
}
