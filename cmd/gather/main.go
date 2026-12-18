package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/achenglike/gather/internal/admin"
	"github.com/achenglike/gather/internal/core"
)

type config struct {
	listen, dir, endpoint, master, gatewayConfig, tokenOut string
	initAdmin                                              bool
	level                                                  slog.Level
}

// Return only the name of a known field. Flag errors may include raw input.
func parse(args []string) (config, string) {
	var c config
	fs := flag.NewFlagSet("gather", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c.listen = "127.0.0.1:8317"
	if len(args) > 0 && args[0] == "init-admin" {
		args = args[1:]
		c.initAdmin = true
		fs.StringVar(&c.tokenOut, "token-out", "", "new private token file")
	} else {
		fs.StringVar(&c.listen, "listen", c.listen, "IPv4 loopback address and port")
		fs.StringVar(&c.endpoint, "admin-endpoint", "", "private local management endpoint")
		fs.StringVar(&c.master, "master-key-file", "", "private master key file")
		fs.StringVar(&c.gatewayConfig, "gateway-config", "", "static business gateway configuration")
	}
	base, err := os.UserConfigDir()
	var dir string
	if err == nil {
		dir = filepath.Join(base, "gather")
	}
	fs.StringVar(&c.dir, "data-dir", dir, "local data directory")
	level := fs.String("log-level", "info", "debug, info, warn, error")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if len(args) > 0 {
			last := strings.TrimLeft(args[len(args)-1], "-")
			if fs.Lookup(last) != nil {
				return c, last
			}
		}
		return c, "arguments"
	}
	if c.initAdmin && c.tokenOut == "" {
		return c, "token-out"
	}
	var invalid string
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "admin-endpoint", "master-key-file", "gateway-config", "token-out":
			if f.Value.String() == "" || strings.ContainsRune(f.Value.String(), 0) {
				invalid = f.Name
			}
		}
	})
	if invalid != "" {
		return c, invalid
	}
	ap, err := netip.ParseAddrPort(c.listen)
	if err != nil || !ap.Addr().Is4() || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return c, "listen"
	}
	c.listen = ap.String()
	if c.dir == "" || strings.ContainsRune(c.dir, 0) {
		return c, "data-dir"
	}
	if c.dir, err = filepath.Abs(c.dir); err != nil {
		return c, "data-dir"
	}
	levels := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}
	var ok bool
	if c.level, ok = levels[*level]; !ok {
		return c, "log-level"
	}
	return c, ""
}

func logger(out io.Writer, level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: level, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		switch a.Key {
		case slog.MessageKey:
			a.Key = "event"
		case slog.TimeKey, slog.LevelKey, "field", "reason", "listen", "sqlite", "request_id", "outcome", "committed", "interrupted", "protocol":
		default:
			return slog.Attr{}
		}
		return a
	}}))
}

func run(args []string, out io.Writer) int {
	c, bad := parse(args)
	log := logger(out, c.level)
	if bad != "" {
		log.Error("startup_failed", "reason", "invalid_config", "field", bad)
		return 2
	}
	log.Debug("config_validated")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if c.initAdmin {
		if err := admin.Init(ctx, c.dir, c.tokenOut); err != nil {
			log.Error("initialization_failed", "reason", err.Error())
			return 1
		}
		log.Info("admin_initialized")
		return 0
	}
	if core.RunWithOptions(ctx, c.listen, c.dir, log, core.Options{AdminEndpoint: c.endpoint, MasterKeyFile: c.master, GatewayConfig: c.gatewayConfig}) != nil {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }
