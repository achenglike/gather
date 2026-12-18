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

	"github.com/achenglike/gather/internal/admin"
	"github.com/achenglike/gather/internal/gateway"
	"github.com/achenglike/gather/internal/store"
)

const drainTimeout = 10 * time.Second

type runtime struct {
	lock       *os.File
	listener   net.Listener
	private    net.Listener
	business   net.Listener
	management *admin.Service
	gateway    *gateway.Service
	state      *store.Store
	log        *slog.Logger
	draining   atomic.Bool
	unhealthy  atomic.Bool
}

type Options struct{ AdminEndpoint, MasterKeyFile, GatewayConfig string }

func Run(ctx context.Context, listen, dir string, log *slog.Logger) error {
	return RunWithOptions(ctx, listen, dir, log, Options{})
}

func RunWithOptions(ctx context.Context, listen, dir string, log *slog.Logger, opts Options) error {
	log.Info("starting")
	r, err := startConfigured(ctx, listen, dir, log, store.Open, opts)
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
	return startConfigured(ctx, addr, dir, log, open, Options{})
}

func startConfigured(ctx context.Context, addr, dir string, log *slog.Logger, open func(context.Context, string) (*store.Store, error), opts Options) (*runtime, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, err := gateway.LoadConfig(opts.GatewayConfig)
	if err != nil {
		return nil, err
	}
	lock, err := store.Lock(dir)
	if err != nil {
		return nil, err
	}
	r := &runtime{lock: lock, log: log}
	// Reserve the ports and check the saved alias targets before Open can
	// create a database, migrate it or update the running marker.
	if err := r.initialize(ctx, addr, dir, open, opts, cfg); err != nil || ctx.Err() != nil {
		if closeErr := r.cancelStartup(); closeErr != nil {
			return nil, closeErr
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return r, nil
}

func listenTCP(ctx context.Context, network, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, network, addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, errors.New("port_in_use")
	}
	if err != nil {
		return nil, errors.New("listen_failed")
	}
	return ln, nil
}

func (r *runtime) initialize(ctx context.Context, addr, dir string, open func(context.Context, string) (*store.Store, error), opts Options, cfg gateway.Config) error {
	var err error
	r.listener, err = listenTCP(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	if cfg.Listen != "" {
		r.business, err = listenTCP(ctx, "tcp", cfg.Listen)
		if err != nil {
			return err
		}
	}
	if len(cfg.Aliases) > 0 {
		versions, err := store.ChannelEndpointVersions(ctx, dir)
		if err != nil {
			return err
		}
		if err := cfg.ValidateEndpoints(versions); err != nil {
			return err
		}
	}
	r.state, err = open(ctx, dir)
	if err != nil {
		return err
	}
	if r.state.Unclean {
		r.log.Warn("unclean_shutdown", "reason", "previous_run_interrupted")
	}
	if !r.check(ctx) {
		return store.ErrState
	}
	r.management, err = admin.New(ctx, r.state, dir, opts.MasterKeyFile, opts.AdminEndpoint != "")
	if err != nil {
		return err
	}
	if opts.AdminEndpoint != "" {
		r.private, err = admin.Listen(opts.AdminEndpoint)
		if err != nil {
			return err
		}
	}
	if r.business != nil {
		r.gateway = gateway.New(cfg, r.management, r.log)
	}
	return nil
}

func (r *runtime) cancelStartup() error {
	if r.listener != nil {
		r.listener.Close()
	}
	if r.private != nil {
		r.private.Close()
	}
	if r.business != nil {
		r.business.Close()
	}
	var err error
	if r.state != nil {
		// Preserve evidence of a previous crash if this run never became ready.
		err = r.state.Close(!r.state.Unclean)
	}
	if r.lock.Close() != nil && err == nil {
		return store.ErrDirectory
	}
	return err
}

func (r *runtime) check(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return (r.management == nil || r.management.Ready()) && r.state.Check(ctx)
}

func (r *runtime) health(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path != "/livez" && req.URL.Path != "/readyz" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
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
	listeners := []net.Listener{r.listener}
	handlers := []http.Handler{handler}
	if r.private != nil {
		listeners = append(listeners, r.private)
		handlers = append(handlers, r.management)
	}
	if r.business != nil {
		listeners = append(listeners, r.business)
		handlers = append(handlers, r.gateway)
	}
	servers := make([]*http.Server, len(listeners))
	done := make(chan error, len(listeners))
	for i, ln := range listeners {
		srv := &http.Server{
			Handler:           handlers[i],
			BaseContext:       func(net.Listener) context.Context { return requests },
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       5 * time.Second,
			IdleTimeout:       30 * time.Second,
			WriteTimeout:      15 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		if ln == r.business {
			srv.WriteTimeout = gateway.RequestTimeout + 15*time.Second
		}
		servers[i] = srv
		go func() { done <- srv.Serve(ln) }()
	}
	event := "ready"
	if !r.management.Ready() {
		event = "recovery_required"
	}
	r.log.Info(event, "listen", r.listener.Addr().String(), "sqlite", r.state.SQLite)
	var failure error
	select {
	case <-ctx.Done():
		r.draining.Store(true)
		r.log.Info("draining")
		drain, stop := context.WithTimeout(context.Background(), timeout)
		stopped := make(chan error, len(servers))
		for _, srv := range servers {
			go func() { stopped <- srv.Shutdown(drain) }()
		}
		for range servers {
			err := <-stopped
			if errors.Is(err, context.DeadlineExceeded) {
				failure = errors.New("drain_timeout")
			} else if err != nil {
				failure = errors.New("shutdown_failed")
			}
			if !errors.Is(<-done, http.ErrServerClosed) {
				failure = errors.New("serve_failed")
			}
		}
		stop()
	case <-done:
		r.draining.Store(true)
		failure = errors.New("serve_failed")
	}
	if failure != nil {
		cancel()
		for _, srv := range servers {
			srv.Close()
		}
	}
	if err := r.state.Close(failure == nil && r.management.Ready()); err != nil && failure == nil {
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
