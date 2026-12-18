//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/admin"
	"github.com/achenglike/gather/internal/testupstream"
)

func TestChannelProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	root, err := os.MkdirTemp("/tmp", "gather-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	path := func(name string) string { return filepath.Join(root, name) }
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
		filepath.Join(cwd, "../../internal/admin/default_network.go"): filepath.Join(cwd, "testdata/local.go"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("fixture.json", overlay)
	binary := path("gather")
	if logs, err := exec.CommandContext(ctx, "go", "build", "-overlay", path("fixture.json"), "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(logs))
	}
	init := exec.CommandContext(ctx, binary, "init-admin", "--data-dir", path("data"), "--token-out", path("token"))
	var events, stdout bytes.Buffer
	init.Stdout = &stdout
	init.Stderr = &events
	if err = init.Run(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path("token"))
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(string(raw))
	const marker = "synthetic-process-key-"
	upstream := testupstream.NewDirectory(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/models" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+marker) {
			t.Error("unexpected request")
		}
		io.WriteString(w, `{"data":[{"id":"test"}]}`)
	})
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(upstream.Listener.Addr().String())
	write("cert", upstream.Certificate().Raw)
	write("master", bytes.Repeat([]byte{0x73}, 32))
	write("wrong", bytes.Repeat([]byte{0x74}, 32))
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path("api"))
	}}}
	var c admin.Channel
	request := func(method, route, body string, version int64, want int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, "http://local/admin/v1/"+route, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if version > 0 {
			req.Header.Set("If-Match", strconv.FormatInt(version, 10))
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || bytes.Contains(b, []byte(marker)) || bytes.Contains(b, []byte(token)) {
			t.Fatal(method, route, res.StatusCode, err)
		}
		if want == 200 && strings.HasPrefix(route, "channels") {
			c = admin.Channel{}
			if err = json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			t.Log(method, "channel version", c.Version, "received", upstream.Received.Load())
		}
		return b
	}
	start := func(master string, ready int) func() {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, "--data-dir", path("data"), "--listen", addr, "--admin-endpoint", path("api"), "--master-key-file", path(master))
		cmd.Env = append(os.Environ(), "FIXTURE_CERT="+path("cert"), "FIXTURE_PORT="+port)
		cmd.Stdout = &stdout
		stderr, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(io.TeeReader(stderr, &events))
		for {
			if !scanner.Scan() {
				t.Fatal("command did not start")
			}
			if strings.Contains(scanner.Text(), `"ready"`) || strings.Contains(scanner.Text(), `"recovery_required"`) {
				break
			}
		}
		for route, want := range map[string]int{"/readyz": ready, "/livez": 200, "/admin/v1/channels": 404, "/admin/v1/access-keys": 404, "/v1/models": 404} {
			resp, err := http.Get("http://" + addr + route)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Fatal(route, resp.StatusCode)
			}
		}
		return func() {
			client.CloseIdleConnections()
			if err := cmd.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			for scanner.Scan() {
			}
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		}
	}
	stop := start("master", 200)
	request("POST", "channels", `{"name":"A","endpoint":"https://example.com"}`, 0, 200)
	route := "channels/" + c.ID
	request("PATCH", route, `{"endpoint_version":1,"probe":true}`, 1, 200)
	for _, n := range []string{"1", "2"} {
		request("POST", route+"/credentials", `{"endpoint_version":1,"key":"`+marker+n+`"}`, c.Version, 200)
		for _, action := range []string{"verify", "activate"} {
			request("POST", route+"/credentials/"+n+"/"+action, "", c.Version, 200)
		}
	}
	if c.Version != 8 || c.Credentials[0].State != "revoked" || c.Credentials[1].State != "active" || upstream.Received.Load() != 2 {
		t.Fatal("rotation")
	}
	stop()
	stop = start("wrong", 503)
	request("POST", route+"/credentials/2/verify", "", 8, 503)
	stop()
	stop = start("master", 503)
	var recovery struct {
		Version int64
		ID      string `json:"recovery_id"`
	}
	if err = json.Unmarshal(request("GET", "recovery", "", 0, 200), &recovery); err != nil {
		t.Fatal(err)
	}
	request("POST", "recovery/confirm", `{"recovery_id":"`+recovery.ID+`"}`, recovery.Version, 200)
	request("POST", route+"/credentials/2/revoke", "", c.Version, 200)
	stop()
	stop = start("master", 200)
	request("GET", route, "", 0, 200)
	request("POST", route+"/credentials/2/verify", "", c.Version, 404)
	stop()
	if c.Version != 9 || c.Credentials[1].State != "revoked" || upstream.Received.Load() != 2 || stdout.Len() != 0 || strings.Contains(events.String(), token) || strings.Contains(events.String(), marker) {
		t.Fatal("restart or redaction")
	}
	db, err := sql.Open("sqlite", path("data/gather.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var audits, wrapped int
	err = db.QueryRow("SELECT count(*),(SELECT count(wrapped_key) FROM credentials) FROM audit").Scan(&audits, &wrapped)
	if err != nil || audits != 11 || wrapped != 0 {
		t.Fatal(audits, wrapped, err)
	}
	t.Log("audit records", audits, "wrapped keys", wrapped)

	// Simulate an audit failure in a real process. Only the application
	// revocation fails, then the next boot must require confirmation.
	if _, err = db.Exec(`CREATE TRIGGER fail_app BEFORE INSERT ON audit WHEN NEW.action='app_revoke'
 BEGIN SELECT RAISE(ABORT,'test'); END`); err != nil {
		t.Fatal(err)
	}
	stop = start("master", 200)
	var app struct {
		Version     int64
		Token       string
		Application struct{ ID, State string }
	}
	if err = json.Unmarshal(request("POST", "access-keys", `{"name":"editor"}`, int64(audits), 200), &app); err != nil || app.Token == "" {
		t.Fatal("create app", err)
	}
	appPath := "access-keys/" + app.Application.ID
	failed := request("POST", appPath+"/revoke", "", app.Version, 503)
	if !bytes.Contains(failed, []byte("restriction_not_saved")) {
		t.Fatal("missing persistence warning")
	}
	checkHealth := func(route string, want int) {
		t.Helper()
		res, err := http.Get("http://" + addr + route)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatal(route, res.StatusCode)
		}
	}
	checkHealth("/livez", 200)
	checkHealth("/readyz", 503)
	stop()
	if _, err = db.Exec("DROP TRIGGER fail_app"); err != nil {
		t.Fatal(err)
	}
	stop = start("master", 503)
	current := request("GET", "recovery", "", 0, 200)
	if !bytes.Contains(current, []byte(app.Application.ID)) || bytes.Contains(current, []byte(app.Token)) {
		t.Fatal("invalid recovery view")
	}
	request("POST", appPath+"/revoke", "", app.Version, 200)
	if err = json.Unmarshal(request("GET", "recovery", "", 0, 200), &recovery); err != nil {
		t.Fatal(err)
	}
	request("POST", "recovery/confirm", `{"recovery_id":"`+recovery.ID+`"}`, recovery.Version, 200)
	checkHealth("/readyz", 200)
	stop()
	stop = start("master", 200)
	if err = json.Unmarshal(request("GET", appPath, "", 0, 200), &app); err != nil || app.Application.State != "revoked" {
		t.Fatal("revocation lost", err)
	}
	stop()
	var digests int
	if err = db.QueryRow("SELECT count(digest) FROM applications").Scan(&digests); err != nil || digests != 0 || strings.Contains(events.String(), app.Token) || stdout.Len() != 0 || upstream.Received.Load() != 2 {
		t.Fatal("unexpected side effect or credential retained", err)
	}

}
