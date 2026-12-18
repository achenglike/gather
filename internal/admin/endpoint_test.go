package admin

import (
	"io"
	"net/http"
	"testing"
)

func TestEndpoint(t *testing.T) {
	for input, want := range map[string]string{
		"https://example.org/a%3Bb/v%31/": "https://example.org:443/a%3Bb/v%31/models",
		"https://example.org/a;b/":        "https://example.org:443/a;b/v1/models",
		"https://EXAMPLE.org/custom/v1/":  "https://example.org:443/custom/v1/models",
		"https://example.org:443/":        "https://example.org:443/v1/models",
		"HTTPS://example.org:8443/A":      "https://example.org:8443/A/v1/models",
		"https://[2001:4860::1]/v1":       "https://[2001:4860::1]:443/v1/models",
		"https://example.org/v10":         "https://example.org:443/v10/v1/models",
	} {
		got, err := normalize(input)
		again, secondErr := normalize(got)
		if err != nil || directoryURL(got) != want || secondErr != nil || again != got {
			t.Errorf("%s: %s %v", input, got, err)
		}
	}
	for _, v := range []string{"https://example.org/a b/p%3Aq", "http://example.org", "https://", "https://u@a", "https://a?", "https://a#", "https://a/..", "https://a/./x", "https://a/%2f", "https://a/%252e", "https://a/%5C", "https://a//v1", "https://a\\b", "https://x/y\n", "https://a:", "https://a:0", "https://a:65536", "https://a:-1", "https://a..b", "https://[fe80::1%25zone]", "https://[bad]", "https://127.1", "https://a/a%00"} {
		if _, err := normalize(v); err == nil {
			t.Error(v)
		}
	}
}

func TestEncodedEndpointChange(t *testing.T) {
	f := setup(t)
	f.master = keyPath(t, 5)
	f.restart(t)
	c := f.want(t, 200, "POST", "channels", 0, `{"name":"A","endpoint":"https://example.com/p:q"}`)
	path := "channels/" + c.ID
	f.want(t, 200, "PATCH", path, 1, `{"endpoint_version":1,"probe":true,"trust":"owned","private_ip":"10.0.0.8"}`)
	f.want(t, 200, "POST", path+"/credentials", 2, sampleKey)
	c = f.want(t, 200, "PATCH", path, 3, `{"endpoint":"https://example.com/p%3Aq/"}`)
	if c.Endpoint != "https://example.com:443/p%3Aq" || c.EndpointVersion != 2 || c.Probe || c.PrivateIP != "" || c.Trust != "pending" || c.Credentials[0].State != "revoked" {
		t.Fatal("encoded path retained old binding", c)
	}
	f.want(t, 200, "PATCH", path, 4, `{"endpoint_version":2,"probe":true}`)
	f.want(t, 200, "POST", path+"/credentials", 5, `{"endpoint_version":2,"key":"new-credential"}`)
	u := f.route(t, func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/p%3Aq/v1/models" || r.Header.Get("Authorization") != "Bearer new-credential" {
			t.Error("wrong upstream path or key")
		}
		io.WriteString(w, directory)
	})
	f.want(t, 404, "POST", path+"/credentials/1/verify", 6, "")
	f.want(t, 200, "POST", path+"/credentials/2/verify", 6, "")
	if u.Received.Load() != 1 {
		t.Fatal("wrong request count")
	}
}
