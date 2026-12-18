package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"time"
)

const (
	appPrefix   = "gather_app_"
	appIDLength = 32 // randomID encodes 16 bytes as hex.
)

var unauthorized = problem{401, "unauthorized"}

// Only committed applications are shared. Never mutate a published targets map.
type application struct {
	id, name, state string
	expires         time.Time
	tokenVersion    int64
	digest          []byte
	targets         map[string]int64
}

func (a application) status(now time.Time) string {
	if a.state != "revoked" && !a.expires.IsZero() && !now.Before(a.expires) {
		return "expired"
	}
	return a.state
}

func appDigest(token string) []byte {
	h := sha256.Sum256([]byte("gather/access/v1\x00" + token))
	return h[:]
}

func (a *application) issue(random [32]byte) string {
	token := appPrefix + a.id + "." + base64.RawURLEncoding.EncodeToString(random[:])
	a.tokenVersion++
	a.digest = appDigest(token)
	return token
}

// Authenticate accepts the Authorization header values of one application request.
func (s *Service) Authenticate(headers []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.authenticate(headers)
	return a.id, err
}

func (s *Service) authenticate(headers []string) (application, error) {
	if !s.Ready() {
		return application{}, recoveryRequired
	}
	if len(headers) != 1 {
		return application{}, unauthorized
	}
	token, ok := strings.CutPrefix(headers[0], "Bearer ")
	if !ok || !strings.HasPrefix(token, appPrefix) || len(token) != len(appPrefix)+appIDLength+1+base64.RawURLEncoding.EncodedLen(32) {
		return application{}, unauthorized
	}
	id, _, ok := strings.Cut(token[len(appPrefix):], ".")
	a := s.apps[id]
	if !ok || subtle.ConstantTimeCompare(appDigest(token), a.digest) != 1 || a.status(s.now()) != "enabled" {
		return application{}, unauthorized
	}
	return a, nil
}
