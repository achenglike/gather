package admin

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/testupstream"
)

func activateBusiness(t *testing.T, f *fixture, c Channel, handler http.HandlerFunc) (*testupstream.Directory, appResult, Target) {
	t.Helper()
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/custom/v1/models" {
			_, _ = io.WriteString(w, directory)
			return
		}
		handler(w, r)
	})
	c = f.want(t, 200, "POST", "channels/"+c.ID+"/credentials/1/verify", c.Version, "")
	c = f.want(t, 200, "POST", "channels/"+c.ID+"/credentials/1/activate", c.Version, "")
	c = f.want(t, 200, "PATCH", "channels/"+c.ID, c.Version, `{"trust":"public","business":"public","probe":false,"endpoint_version":1}`)
	a := f.issueFor(t, "business", c)
	target := Target{ChannelID: c.ID, EndpointVersion: c.EndpointVersion, Model: "upstream-model"}
	return u, a, target
}

func TestBusinessRoundTripWhitelist(t *testing.T) {
	f, c := withKey(t)
	u, app, target := activateBusiness(t, f, c, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/custom/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+secretMarker || r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unsafe or incorrect outbound request")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != `{"model":"upstream-model"}` {
			t.Errorf("body = %s", body)
		}
		io.WriteString(w, `{"id":"ok","model":"upstream-model","choices":[]}`)
	})
	access, err := f.Authorize(app.headers(), Limits{[]Target{target}, []Target{target}, []Target{target}})
	if err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "application/json")
	headers.Set("Cookie", "must-not-forward")
	headers.Set("Proxy-Authorization", "must-not-forward")
	resp, _, err := f.BusinessRoundTrip(t.Context(), access, target, "chat/completions", http.MethodPost, []byte(`{"model":"upstream-model"}`), headers)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || u.Received.Load() != 2 {
		t.Fatalf("status=%d received=%d", resp.StatusCode, u.Received.Load())
	}
}

func TestBusinessRoundTripRechecksBeforeWrite(t *testing.T) {
	for _, action := range []string{"rotate", "disable", "revoke", "disable-enable", "remove-restore", "channel", "business", "credential"} {
		t.Run(action, func(t *testing.T) {
			f, c := withKey(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var businessReceived atomic.Int64
			u, app, target := activateBusiness(t, f, c, func(w http.ResponseWriter, r *http.Request) {
				businessReceived.Add(1)
			})
			original := f.network.dial
			f.network.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := original(ctx, network, addr)
				close(entered)
				<-release
				return conn, err
			}
			access, err := f.Authorize(app.headers(), Limits{[]Target{target}, []Target{target}, []Target{target}})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, _, err := f.BusinessRoundTrip(t.Context(), access, target, "chat/completions", http.MethodPost, []byte(`{"model":"upstream-model"}`), http.Header{"Content-Type": []string{"application/json"}})
				done <- err
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("dial did not start")
			}
			path := "/" + app.Application.ID
			channel := "channels/" + c.ID
			current := f.channels[c.ID]
			want := unauthorized
			switch action {
			case "disable-enable":
				f.app(t, "POST", path+"/disable", "", 200)
				f.app(t, "POST", path+"/enable", "", 200)
			case "remove-restore":
				f.app(t, "PATCH", path, grantBody(), 200)
				f.app(t, "PATCH", path, grantBody(current), 200)
				want = forbidden
			case "channel":
				f.want(t, 200, "PATCH", channel, current.Version, `{"enabled":false}`)
				want = forbidden
			case "business":
				current = f.want(t, 200, "PATCH", channel, current.Version, `{"endpoint_version":1,"business":"none"}`)
				f.want(t, 200, "PATCH", channel, current.Version, `{"endpoint_version":1,"business":"public"}`)
				want = forbidden
			case "credential":
				f.want(t, 200, "POST", channel+"/credentials/1/revoke", current.Version, "")
				want = forbidden
			default:
				f.app(t, "POST", path+"/"+action, "", 200)
			}
			close(release)
			if err := <-done; err != want {
				t.Fatal("expected", want, "got", err)
			}
			if u.Received.Load() != 1 || businessReceived.Load() != 0 {
				t.Fatal("revoked request reached upstream")
			}
		})
	}
}

func TestBusinessDelivery(t *testing.T) {
	for _, mode := range []string{"dns", "dial", "tls", "disconnect", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			f, c := withKey(t)
			u, app, target := activateBusiness(t, f, c, func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				if mode == "disconnect" {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Location", "https://example.com/forbidden")
				w.WriteHeader(307)
			})
			switch mode {
			case "dns":
				f.network.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, net.ErrClosed }
			case "dial":
				f.network.dial = testupstream.RefuseDial
			case "tls":
				f.network.roots = x509.NewCertPool()
			}
			only := []Target{target}
			access, err := f.Authorize(app.headers(), Limits{only, only, only})
			if err != nil {
				t.Fatal(err)
			}
			resp, state, err := f.BusinessRoundTrip(t.Context(), access, target, "responses", "POST", []byte("{}"), nil)
			if resp != nil {
				defer resp.Body.Close()
			}
			switch mode {
			case "disconnect":
				if state != SentUnknown || err == nil || u.Received.Load() != 2 {
					t.Fatal(state, err)
				}
			case "redirect":
				if err != nil || resp.StatusCode != 307 || u.Received.Load() != 2 {
					t.Fatal(state, err)
				}
			default:
				if err == nil || state != NotSent || u.Received.Load() != 1 {
					t.Fatal(state, err)
				}
			}
		})
	}
	if got := apiURL("https://example.com:443/p%3Aq/v1", "responses"); got != "https://example.com:443/p%3Aq/v1/responses" {
		t.Fatal(got)
	}
}
