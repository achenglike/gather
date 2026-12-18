package admin

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secretMarker = "synthetic-upstream-marker-9876543210"
const sampleKey = `{"endpoint_version":1,"key":"` + secretMarker + `"}`

func keyPath(t *testing.T, value byte) string {
	p := filepath.Join(t.TempDir(), "master")
	file, err := createSecret(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(bytes.Repeat([]byte{value}, 32)); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func withKey(t *testing.T) (*fixture, Channel) {
	f := setup(t)
	f.master = keyPath(t, 5)
	f.restart(t)
	c := f.register(t)
	path := "channels/" + c.ID
	f.want(t, 200, "PATCH", path, 1, `{"endpoint_version":1,"probe":true}`)
	c = f.want(t, 200, "POST", path+"/credentials", 2, sampleKey)
	return f, c
}

func TestVault(t *testing.T) {
	f, c := withKey(t)
	path := "channels/" + c.ID
	if c.Credentials[0].State != "candidate" {
		t.Fatal(c)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(filepath.Join(f.dir, "gather.db"+suffix))
		if err != nil && !os.IsNotExist(err) || bytes.Contains(b, []byte(secretMarker)) || bytes.Contains(b, []byte(f.token)) {
			t.Fatal("storage", err)
		}
	}
	for _, p := range []string{path, "channels", "recovery"} {
		w := f.call("GET", p, 0, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), secretMarker) || strings.Contains(w.Body.String(), "ciphertext") {
			t.Fatal("response")
		}
	}
	f.restart(t)
	if !f.Ready() {
		t.Fatal("valid key rejected")
	}
	if err := f.db.Transaction(t.Context(), func(tx *sql.Tx) error {
		for _, field := range []string{"id", "endpoint", "account", "version", "endpoint_version"} {
			other, k := c, c.Credentials[0]
			switch field {
			case "id":
				other.ID = "other"
			case "account":
				other.Account = "other"
			case "endpoint":
				other.Endpoint = "https://evil.example:443"
			case "version":
				k.Version++
			case "endpoint_version":
				other.EndpointVersion++
			}
			if _, err := f.unseal(tx, other, k); err == nil {
				t.Fatal(field)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	original := f.master
	for _, p := range []string{"", keyPath(t, 7)} {
		f.master = p
		f.restart(t)
		if f.Ready() || f.reason != "credential_unavailable" {
			t.Fatal("bad master accepted")
		}
		f.want(t, 503, "POST", path+"/credentials", 3, sampleKey)
		f.confirmRecovery(t, 503, f.recovery(t))
	}
	f.master = original
	f.restart(t)
	f.confirmRecovery(t, 200, f.recovery(t))
	f.exec(t, "UPDATE credentials SET ciphertext=randomblob(48)")
	f.restart(t)
	if f.Ready() {
		t.Fatal("altered ciphertext accepted")
	}
	f.want(t, 200, "POST", path+"/credentials/1/revoke", 3, "")
	f.confirmRecovery(t, 200, f.recovery(t))
	f.restart(t)
	if !f.Ready() || f.channels[c.ID].Credentials[0].State != "revoked" {
		t.Fatal("revocation lost")
	}
}

func TestEndpointMoveAndNoMaster(t *testing.T) {
	f := setup(t)
	c := f.register(t)
	f.want(t, 503, "POST", "channels/"+c.ID+"/credentials", 1, sampleKey)
	f, c = withKey(t)
	path := "channels/" + c.ID
	c = f.want(t, 200, "PATCH", path, 3, `{"endpoint":"https://new.example.com"}`)
	if c.Probe || c.Credentials[0].State != "revoked" {
		t.Fatal(c)
	}
	c = f.want(t, 200, "PATCH", path, 4, `{"endpoint":"https://example.com/custom/v1"}`)
	f.want(t, 409, "POST", path+"/credentials", 5, sampleKey)
	f.restart(t)
	if !f.Ready() || f.channels[c.ID].Credentials[0].State != "revoked" {
		t.Fatal("restored credential")
	}
}
