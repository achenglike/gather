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
	"sync/atomic"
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
	var posts atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	upstream := testupstream.NewDirectory(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+marker+"3" || r.Header.Get("Cookie") != "" || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-Api-Key") != "" {
				t.Error("unsafe upstream headers")
			}
			var fields map[string]json.RawMessage
			if json.NewDecoder(r.Body).Decode(&fields) != nil || string(fields["model"]) != `"test"` {
				t.Error("invalid model")
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/chat/completions":
				if fields["messages"] == nil {
					t.Error("missing messages")
				}
				io.WriteString(w, `{"model":"test","choices":[{"message":{"content":"fixture-answer"},"finish_reason":"stop"}]}`)
			case "/v1/responses":
				if fields["input"] == nil {
					t.Error("missing input")
				}
				if string(fields["input"]) == `"synthetic-private"` {
					close(entered)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				io.WriteString(w, `{"model":"test","status":"completed","output":[]}`)
			default:
				t.Error("unexpected route")
			}
			return
		}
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
	var gatewayFile string
	start := func(master string, ready int) func() {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, "--data-dir", path("data"), "--listen", addr, "--admin-endpoint", path("api"), "--master-key-file", path(master))
		if gatewayFile != "" {
			cmd.Args = append(cmd.Args, "--gateway-config", gatewayFile)
		}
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

	// Start the same binary with a separate gateway and a business-only grant.
	stop = start("master", 200)
	request("POST", route+"/credentials", `{"endpoint_version":1,"key":"`+marker+`3"}`, c.Version, 200)
	for _, action := range []string{"verify", "activate"} {
		request("POST", route+"/credentials/3/"+action, "", c.Version, 200)
	}
	request("PATCH", route, `{"endpoint_version":1,"trust":"public","probe":false,"business":"public"}`, c.Version, 200)
	first := c.ID
	request("POST", "channels", `{"name":"B","endpoint":"https://example.com"}`, 0, 200)
	second := c.ID
	other := "channels/" + second
	request("PATCH", other, `{"endpoint_version":1,"probe":true}`, c.Version, 200)
	request("POST", other+"/credentials", `{"endpoint_version":1,"key":"`+marker+`4"}`, c.Version, 200)
	for _, action := range []string{"verify", "activate"} {
		request("POST", other+"/credentials/1/"+action, "", c.Version, 200)
	}
	request("PATCH", other, `{"endpoint_version":1,"trust":"public","business":"public"}`, c.Version, 200)
	issue := func(channel string) (string, string) {
		t.Helper()
		if err := json.Unmarshal(request("GET", "recovery", "", 0, 200), &recovery); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(request("POST", "access-keys", `{"name":"chat","targets":[{"channel_id":"`+channel+`","endpoint_version":1}]}`, recovery.Version, 200), &app); err != nil {
			t.Fatal(err)
		}
		return app.Application.ID, app.Token
	}
	idA, keyA := issue(first)
	_, keyB := issue(second)
	stop()
	business, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := business.Addr().String()
	business.Close()
	gatewayFile = path("gateway.json")
	write("gateway.json", []byte(`{"listen":"`+address+`","aliases":[{"name":"daily-chat","channel_id":"`+first+`","endpoint_version":1,"model":"test","protocols":["chat.completions","responses"]},{"name":"other","channel_id":"`+second+`","endpoint_version":1,"model":"test","protocols":["responses"]}]}`))
	invoke := func(key, endpoint, body string) (int, string) {
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+address+"/v1/"+endpoint, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Cookie", "synthetic-private")
		req.Header.Set("X-Api-Key", "synthetic-private")
		req.Header.Set("Idempotency-Key", "synthetic-private")
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.Header.Get("X-Request-ID") == "" || res.Header.Get("Cache-Control") != "no-store" || bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte(key)) || bytes.Contains(data, []byte("synthetic-private")) {
			t.Error("response headers or redaction")
		}
		return res.StatusCode, string(data)
	}
	stop = start("wrong", 503)
	if status, _ := invoke(keyA, "models", ""); status != 503 {
		t.Fatal(status)
	}
	stop()
	stop = start("master", 503)
	if err = json.Unmarshal(request("GET", "recovery", "", 0, 200), &recovery); err != nil {
		t.Fatal(err)
	}
	request("POST", "recovery/confirm", `{"recovery_id":"`+recovery.ID+`"}`, recovery.Version, 200)
	checkHealth("/readyz", 200)
	if status, b := invoke(keyA, "models", ""); status != 200 || !strings.Contains(b, "daily-chat") || strings.Contains(b, "other") || strings.Contains(b, first) {
		t.Fatal("A list")
	}
	if status, b := invoke(keyB, "models", ""); status != 200 || !strings.Contains(b, "other") || strings.Contains(b, "daily-chat") {
		t.Fatal("B list")
	}
	chat := `{"model":"daily-chat","messages":[{"role":"user","content":"hello"}]}`
	if status, _ := invoke(keyB, "chat/completions", chat); status != 403 || upstream.Received.Load() != 4 {
		t.Fatal("unexpected dispatch", status)
	}
	if status, b := invoke(keyA, "chat/completions", chat); status != 200 || !strings.Contains(b, "fixture-answer") {
		t.Fatal("chat", status)
	}
	if status, b := invoke(keyA, "responses", `{"model":"daily-chat","input":"hello"}`); status != 200 || !strings.Contains(b, "completed") {
		t.Fatal("responses", status)
	}
	result := make(chan int, 1)
	go func() {
		status, _ := invoke(keyA, "responses", `{"model":"daily-chat","input":"synthetic-private"}`)
		result <- status
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		t.Fatal("missing POST")
	}
	if err = json.Unmarshal(request("GET", "recovery", "", 0, 200), &recovery); err != nil {
		t.Fatal(err)
	}
	request("POST", "access-keys/"+idA+"/revoke", "", recovery.Version, 200)
	close(release)
	if status := <-result; status != 401 || posts.Load() != 3 {
		t.Fatal("stale result or replay", status, posts.Load())
	}
	stop()
	for _, secret := range []string{keyA, keyB, marker, "synthetic-private", "fixture-answer"} {
		if strings.Contains(events.String(), secret) {
			t.Fatal("log leak")
		}
		for _, suffix := range []string{"", "-wal"} {
			b, err := os.ReadFile(path("data/gather.db" + suffix))
			if err != nil && !os.IsNotExist(err) || bytes.Contains(b, []byte(secret)) {
				t.Fatal("persistent leak", err)
			}
		}
	}
	if !strings.Contains(events.String(), `"outcome":"COMPLETED"`) {
		t.Fatal("missing gateway diagnostics")
	}
}
