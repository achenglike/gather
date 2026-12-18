// Package core owns the lifetime of the local Gather service.
package core

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/achenglike/gather/internal/store"
)

const drainTimeout = 10 * time.Second

type runtime struct {
	lock      *os.File
	listener  net.Listener
	state     *store.Store
	log       *slog.Logger
	draining  atomic.Bool
	unhealthy atomic.Bool
}

func Run(ctx context.Context, listen, dir string, log *slog.Logger) error {
	log.Info("starting")
	r, err := start(ctx, listen, dir, log, store.Open)
	if errors.Is(err, context.Canceled) {
		log.Info("startup_canceled")
		return nil
	}
	if err != nil {
		log.Error("startup_failed", "reason", err.Error())
		return err
	}
	return r.serve(ctx, http.HandlerFunc(r.health), drainTimeout)
}

// start returns only fixed error categories. Never propagate a driver or OS
// error into diagnostics.
func start(ctx context.Context, addr, dir string, log *slog.Logger, open func(context.Context, string) (*store.Store, error)) (*runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lock, err := store.Lock(dir)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", addr)
	if err != nil {
		lock.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			return nil, errors.New("port_in_use")
		}
		return nil, errors.New("listen_failed")
	}
	db, err := open(ctx, dir)
	if err != nil {
		ln.Close()
		lock.Close()
		return nil, err
	}
	if db.Unclean {
		log.Warn("unclean_shutdown", "reason", "previous_run_interrupted")
	}
	r := &runtime{listener: ln, lock: lock, state: db, log: log}
	ready := r.check(ctx)
	if err := ctx.Err(); err != nil {
		if closeErr := r.cancelStartup(); closeErr != nil {
			return nil, closeErr
		}
		return nil, err
	}
	if !ready {
		ln.Close()
		db.Close(false)
		lock.Close()
		return nil, store.ErrState
	}
	return r, nil
}

func (r *runtime) cancelStartup() error {
	r.listener.Close()
	// Preserve evidence of a previous crash if this run never became ready.
	err := r.state.Close(!r.state.Unclean)
	if r.lock.Close() != nil && err == nil {
		return store.ErrDirectory
	}
	return err
}

func (r *runtime) check(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return r.state.Check(ctx)
}

func (r *runtime) health(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch req.URL.Path {
	case "/livez":
	case "/readyz":
		if r.draining.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		unhealthy := !r.check(req.Context())
		if req.Context().Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.unhealthy.Swap(unhealthy) != unhealthy {
			if unhealthy {
				r.log.Error("state_failed", "reason", "state_unavailable")
			} else {
				r.log.Info("state_restored")
			}
		}
		if unhealthy || r.draining.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (r *runtime) serve(ctx context.Context, handler http.Handler, timeout time.Duration) error {
	if ctx.Err() != nil {
		if err := r.cancelStartup(); err != nil {
			r.log.Error("stop_failed", "reason", err.Error())
			return err
		}
		r.log.Info("startup_canceled")
		return nil
	}
	// A stop signal initiates draining. Requests get their own cancellation
	// tree so they can finish until the deadline.
	requests, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return requests },
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		IdleTimeout:       30 * time.Second,
		WriteTimeout:      15 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(r.listener) }()
	r.log.Info("ready", "listen", r.listener.Addr().String(), "sqlite", r.state.SQLite)
	var failure error
	select {
	case <-ctx.Done():
		r.draining.Store(true)
		r.log.Info("draining")
		drain, stop := context.WithTimeout(context.Background(), timeout)
		err := srv.Shutdown(drain)
		stop()
		if errors.Is(err, context.DeadlineExceeded) {
			failure = errors.New("drain_timeout")
		} else if err != nil {
			failure = errors.New("shutdown_failed")
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			failure = errors.New("serve_failed")
		}
	case <-done:
		r.draining.Store(true)
		failure = errors.New("serve_failed")
	}
	if failure != nil {
		cancel()
		srv.Close()
	}
	if err := r.state.Close(failure == nil); err != nil && failure == nil {
		failure = err
	}
	if err := r.lock.Close(); err != nil && failure == nil {
		failure = store.ErrDirectory
	}
	if failure != nil {
		r.log.Error("stop_failed", "reason", failure.Error())
		return failure
	}
	r.log.Info("stopped")
	return nil
}
