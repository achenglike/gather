//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Use the test executable as a child so that the race detector also covers
// the real argument parser, logging, signal handling and process teardown.
func TestProcess(t *testing.T) {
	if os.Getenv("GATHER_CHILD") == "1" {
		os.Exit(run(os.Args[3:], os.Stderr))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	child := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestProcess$", "--", "--data-dir", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GATHER_CHILD=1")
		return cmd
	}
	address := func() string {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	addr := address()
	invalid := child("--log-level=SECRET-flag")
	if b, err := invalid.CombinedOutput(); err == nil || invalid.ProcessState.ExitCode() != 2 || bytes.Contains(b, []byte("SECRET")) || !bytes.Contains(b, []byte("invalid_config")) {
		t.Fatal(err, string(b))
	}
	for round := 0; round < 3; round++ {
		cmd := child("--listen", addr, "--log-level", "debug")
		var stdout, events bytes.Buffer
		cmd.Stdout = &stdout
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		logs := bufio.NewScanner(io.TeeReader(stderr, &events))
		for {
			if !logs.Scan() {
				t.Fatalf("not ready: %s", events.String())
			}
			var event map[string]string
			if err = json.Unmarshal(logs.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event["event"] == "ready" {
				if event["listen"] != addr {
					t.Fatal(event)
				}
				break
			}
		}
		if strings.Contains(events.String(), "unclean_shutdown") != (round == 1) {
			t.Fatal(events.String())
		}
		if round == 0 {
			blocked := child("--listen", address())
			if b, err := blocked.CombinedOutput(); err == nil || blocked.ProcessState.ExitCode() != 1 || !bytes.Contains(b, []byte("directory_busy")) {
				t.Fatal(err, string(b))
			}
		}
		for path, status := range map[string]int{"/livez": 200, "/readyz": 200, "/v1/models": 404} {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+path+"?q=SECRET-query", strings.NewReader("SECRET-body"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer SECRET-header")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != status || bytes.Contains(body, []byte("SECRET")) || strings.Contains(resp.Header.Get("Location"), "SECRET") {
				t.Fatal(path, status, err)
			}
		}
		sig := os.Interrupt
		if round == 0 {
			sig = os.Kill
		}
		if err = cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		for logs.Scan() {
		}
		if err = logs.Err(); err != nil {
			t.Fatal(err)
		}
		err = cmd.Wait()
		if round == 0 && err == nil || round != 0 && (err != nil || !strings.Contains(events.String(), "stopped")) {
			t.Fatal(err, events.String())
		}
		if stdout.Len() != 0 || strings.Contains(events.String(), "SECRET") || !strings.Contains(events.String(), "config_validated") {
			t.Fatal(stdout.String(), events.String())
		}
	}
}
