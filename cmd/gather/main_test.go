package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfiguration(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(name, home)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	c, bad := parse(nil)
	if bad != "" || c.dir != filepath.Join(base, "gather") || c.listen != "127.0.0.1:8317" || c.level != slog.LevelInfo {
		t.Fatal(c, bad)
	}
	dir := filepath.Join(home, "explicit")
	c, bad = parse([]string{"--listen", "127.0.0.1:65535", "--data-dir", dir, "--log-level=debug"})
	if bad != "" || c.listen != "127.0.0.1:65535" || c.dir != dir || c.level != slog.LevelDebug {
		t.Fatal(c, bad)
	}
	for _, test := range []struct{ field, value string }{
		{"listen", "0.0.0.0:8333"}, {"listen", "localhost:80"}, {"listen", ":8317"}, {"listen", "[::1]:80"}, {"listen", "127.0.0.1:0"}, {"listen", "127.0.0.1:65536"}, {"data-dir", ""}, {"log-level", "SECRET"},
	} {
		var logs bytes.Buffer
		code := run([]string{"--data-dir", dir, "--" + test.field + "=" + test.value}, &logs)
		if code == 0 || !strings.Contains(logs.String(), test.field) || strings.Contains(logs.String(), "SECRET") {
			t.Fatalf("%v: %s", test, logs.String())
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("invalid flags created state")
		}
	}
}

func TestLog(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo} {
		var out bytes.Buffer
		log := logger(&out, level)
		log.Debug("config_validated", "raw", "SECRET")
		log.Error("startup_failed", "reason", "invalid_config", "field", "listen", "input", "SECRET")
		if strings.Contains(out.String(), "SECRET") || strings.Contains(out.String(), "config_validated") != (level == slog.LevelDebug) {
			t.Fatal(out.String())
		}
		d := json.NewDecoder(&out)
		for d.More() {
			var record map[string]string
			if err := d.Decode(&record); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"time", "level", "event"} {
				if record[key] == "" {
					t.Fatal(record)
				}
			}
		}
	}
}

func TestInitialize(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "admin")
	var logs bytes.Buffer
	args := []string{"init-admin", "--data-dir", dir, "--token-out", out}
	if run(args, &logs) != 0 || run(args, &logs) == 0 {
		t.Fatal(logs.String())
	}
	token, err := os.ReadFile(out)
	if err != nil || bytes.Contains(logs.Bytes(), bytes.TrimSpace(token)) || strings.Contains(logs.String(), out) {
		t.Fatal("token output", err)
	}
}
