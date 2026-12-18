package admin

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/testupstream"
)

const directory = `{"data":[{"id":"test-model"}]}`

func (f *fixture) route(t *testing.T, handler http.HandlerFunc) *testupstream.Directory {
	u := testupstream.NewDirectory(handler)
	t.Cleanup(u.Close)
	roots := x509.NewCertPool()
	roots.AddCert(u.Certificate())
	f.network = network{
		roots: roots,
		lookup: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
			if network != "ip" || name != "example.com." {
				t.Error("unexpected DNS", name)
			}
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "8.8.8.8:443" && addr != "10.0.0.8:443" {
				t.Error("unexpected destination", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, u.Listener.Addr().String())
		},
	}
	return u
}

func TestNetwork(t *testing.T) {
	f, c := withKey(t)
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, directory) })
	path := "channels/" + c.ID
	check := path + "/credentials/1/verify"
	var answers []netip.Addr
	f.network.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return answers, nil }
	for _, ip := range []string{"127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "fe80::1", "::1", "10.0.0.8", "100.100.100.200", "::", "192.0.2.1", "fc00::1", "2001:db8::1", "0.0.0.0", "224.0.0.1", "64:ff9b::7f00:1"} {
		answers = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(ip)}
		f.want(t, 403, "POST", check, c.Version, "")
		c.Version++
	}
	answers = []netip.Addr{netip.MustParseAddr("10.0.0.8")}
	c = f.want(t, 200, "PATCH", path, c.Version, `{"trust":"owned","endpoint_version":1,"private_ip":"10.0.0.8"}`)
	roots := f.network.roots
	f.network.roots = x509.NewCertPool()
	f.want(t, 502, "POST", check, c.Version, "")
	f.network.roots = roots
	if u.Received.Load() != 0 {
		t.Fatal("unauthorized request")
	}
	c = f.want(t, 200, "POST", check, c.Version+1, "")
	answers = []netip.Addr{netip.MustParseAddr("10.0.0.9")}
	f.want(t, 403, "POST", check, c.Version, "")
	if u.Received.Load() != 1 {
		t.Fatal("private pin lost")
	}
}

func TestDirectory(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	for _, tc := range []struct {
		status int
		data   string
		want   int
		code   string
	}{
		{200, directory, 200, "ok"}, {200, `{"data":[]}`, 422, "empty_directory"},
		{200, `{"data":[{}]}`, 502, "invalid_directory"}, {200, `{"data":null}`, 502, "invalid_directory"},
		{200, strings.Repeat("x", maxDirectory+1), 502, "directory_too_large"},
		{301, "", 502, "redirect_refused"}, {401, secretMarker, 502, "upstream_unauthorized"},
		{429, "", 429, "upstream_limited"}, {500, "", 502, "upstream_status"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f, c := withKey(t)
			f.restart(t)
			u := f.route(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/custom/v1/models" || r.Host != "example.com:443" || r.Header.Get("Authorization") != "Bearer "+secretMarker || r.Header.Get("Cookie") != "" || r.TLS.ServerName != "example.com" {
					t.Error("request mismatch")
				}
				w.Header().Set("Location", "https://example.com/unapproved")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.data)
			})
			path := "channels/" + c.ID + "/credentials/1/"
			w := f.call("POST", path+"verify", 3, "")
			k := f.channels[c.ID].Credentials[0]
			if w.Code != tc.want || k.Result != tc.code || u.Received.Load() != 1 || strings.Contains(w.Body.String(), secretMarker) || k.State != "candidate" {
				t.Fatal(w.Body, k)
			}
			if tc.want != 200 {
				f.want(t, 409, "POST", path+"activate", 4, "")
			} else if k.Models != 1 {
				t.Fatal(k)
			}
		})
	}
}

func TestCheckCancellation(t *testing.T) {
	for _, before := range []bool{true, false} {
		for _, action := range []string{"disable", "move", "revoke", "probe", "cancel"} {
			t.Run(action, func(t *testing.T) {
				f, c := withKey(t)
				path := "channels/" + c.ID
				check := path + "/credentials/1/verify"
				entered, release := make(chan struct{}), make(chan struct{})
				u := f.route(t, func(w http.ResponseWriter, r *http.Request) {
					if !before {
						close(entered)
						<-release
					}
					io.WriteString(w, directory)
				})
				if before {
					orig := f.network.dial
					f.network.dial = func(ctx context.Context, n, a string) (net.Conn, error) {
						conn, err := orig(ctx, n, a)
						close(entered)
						<-release
						return conn, err
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { _, err := f.verify(ctx, c.ID, 3, 1); done <- err }()
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					close(release)
					t.Fatal("check did not start")
				}
				f.want(t, 409, "POST", check, 3, "")
				switch action {
				case "disable":
					f.want(t, 200, "PATCH", path, 3, `{"enabled":false}`)
				case "move":
					f.want(t, 200, "PATCH", path, 3, `{"endpoint":"https://other.example.com"}`)
				case "revoke":
					f.want(t, 200, "POST", path+"/credentials/1/revoke", 3, "")
				case "probe":
					f.want(t, 200, "PATCH", path, 3, `{"probe":false,"endpoint_version":1}`)
				case "cancel":
					cancel()
				}
				close(release)
				if err := <-done; err == nil {
					t.Fatal("accepted stale result")
				}
				if len(f.inflight) != 0 || f.channels[c.ID].Credentials[0].Result != "" {
					t.Fatal("leaked check")
				}
				if before && u.Received.Load() != 0 || !before && u.Received.Load() != 1 {
					t.Fatal(u.Received.Load())
				}
			})
		}
	}
}

func TestCheckTimeout(t *testing.T) {
	f, c := withKey(t)
	f.timeout = 50 * time.Millisecond
	f.route(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	f.want(t, 504, "POST", "channels/"+c.ID+"/credentials/1/verify", 3, "")
	if len(f.inflight) != 0 || f.channels[c.ID].Credentials[0].Result != "check_timeout" {
		t.Fatal("timeout")
	}
}

func TestBlockDuringDispatch(t *testing.T) {
	f, c := withKey(t)
	path := "channels/" + c.ID
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unauthorized request") })
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	f.want(t, 503, "POST", path+"/credentials/1/revoke", 3, "")
	f.want(t, 503, "POST", path+"/credentials/1/verify", 3, "")
	f.restart(t)
	f.want(t, 503, "POST", path+"/credentials/1/verify", 3, "")
	f.want(t, 200, "POST", path+"/credentials/1/revoke", 3, "")
	f.confirmRecovery(t, 200, f.recovery(t))
	f.restart(t)
	f.want(t, 404, "POST", path+"/credentials/1/verify", 4, "")
	if u.Received.Load() != 0 {
		t.Fatal("unexpected dispatch")
	}
}

func TestRotation(t *testing.T) {
	f, c := withKey(t)
	now := time.Unix(5_000, 0)
	f.now = func() time.Time { return now }
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer bad" {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, directory)
	})
	path := "channels/" + c.ID
	keys := path + "/credentials"
	action := func(status int, suffix string) {
		t.Helper()
		f.want(t, status, "POST", keys+suffix, c.Version, "")
		c = f.channels[c.ID]
	}
	action(409, "/1/activate")
	action(200, "/1/verify")
	now = now.Add(5 * time.Minute)
	action(409, "/1/activate")
	action(200, "/1/verify")
	c = f.want(t, 200, "PATCH", path, c.Version, `{"name":"new name"}`)
	action(409, "/1/activate")
	action(200, "/1/verify")
	action(200, "/1/activate")
	c = f.want(t, 200, "PATCH", path, c.Version, `{"trust":"public","probe":false,"business":"public","endpoint_version":1}`)
	action(403, "/1/verify")
	c = f.want(t, 200, "PATCH", path, c.Version, `{"probe":true,"endpoint_version":1}`)
	c = f.want(t, 200, "POST", keys, c.Version, `{"endpoint_version":1,"key":"bad"}`)
	action(502, "/2/verify")
	action(409, "/2/activate")
	if c.Credentials[0].State != "active" || c.Business != "public" {
		t.Fatal("lost active credential")
	}
	c = f.want(t, 200, "POST", keys, c.Version, `{"endpoint_version":1,"key":"good"}`)
	action(200, "/3/verify")
	f.exec(t, "CREATE TEMP TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END")
	action(503, "/3/activate")
	if c.Credentials[0].State != "active" || c.Credentials[2].State != "candidate" {
		t.Fatal("incomplete rotation")
	}
	f.exec(t, "DROP TRIGGER fail")
	action(200, "/3/activate")
	f.restart(t)
	c = f.channels[c.ID]
	if c.Business != "none" || c.Credentials[0].State != "revoked" || c.Credentials[2].State != "active" || u.Received.Load() != 5 {
		t.Fatal(c, u.Received.Load())
	}
	action(404, "/1/verify")
	action(200, "/3/revoke")
	f.restart(t)
	action(404, "/3/verify")
	if u.Received.Load() != 5 {
		t.Fatal("revoked credential reached upstream after restart")
	}
}

func TestRotationRechecksCandidate(t *testing.T) {
	f, c := withKey(t)
	f.route(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, directory) })
	keys := "channels/" + c.ID + "/credentials"
	f.want(t, 200, "POST", keys+"/1/verify", 3, "")
	f.want(t, 200, "POST", keys+"/1/activate", 4, "")
	f.want(t, 200, "POST", keys, 5, `{"endpoint_version":1,"key":"second"}`)
	f.want(t, 200, "POST", keys+"/2/verify", 6, "")
	f.exec(t, "UPDATE credentials SET ciphertext=randomblob(42) WHERE version=2")
	f.want(t, 503, "POST", keys+"/2/activate", 7, "")
	if f.Ready() || f.channels[c.ID].Credentials[0].State != "active" {
		t.Fatal("invalid key replaced working credential")
	}
	f.want(t, 200, "POST", keys+"/2/revoke", 7, "")
	f.confirmRecovery(t, 200, f.recovery(t))
	f.restart(t)
	if !f.Ready() || f.channels[c.ID].Credentials[0].State != "active" {
		t.Fatal("rotation was not atomic")
	}
}

func TestDirectoryStrictJSON(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate data": `{"data":[{"id":"first"}],"data":[{}]}`,
		"duplicate id":   `{"data":[{"id":"first","\u0069d":"second"}]}`,
		"invalid UTF-8":  "{\"data\":[{\"id\":\"\xff\"}]}",
		"missing data":   `{"DATA":[{"id":"test"}]}`,
		"missing id":     `{"data":[{"ID":"test"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			f, c := withKey(t)
			u := f.route(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })
			path := "channels/" + c.ID + "/credentials/1/"
			f.want(t, 502, "POST", path+"verify", 3, "")
			f.want(t, 409, "POST", path+"activate", 4, "")
			k := f.channels[c.ID].Credentials[0]
			if k.Result != "invalid_directory" || k.State != "candidate" || u.Received.Load() != 1 {
				t.Fatal(k)
			}
		})
	}
}

func TestFixtureRestartPreservesNetwork(t *testing.T) {
	f, c := withKey(t)
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, directory) })
	roots := f.network.roots
	f.restart(t)
	// Check the fixture before any operation that could otherwise use real DNS.
	if f.network.roots != roots {
		t.Fatal("test network lost on restart")
	}
	f.want(t, 200, "POST", "channels/"+c.ID+"/credentials/1/verify", 3, "")
	if u.Received.Load() != 1 {
		t.Fatal("request bypassed test upstream")
	}
}
