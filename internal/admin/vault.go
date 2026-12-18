package admin

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

const algorithm = "AES-256-GCM-v1"

var errLocked = errors.New("credential_unavailable")

// The file provider is only used at startup. A desktop keychain provider
// can supply the same 32-byte wrapping key without changing the database.
type keyProvider interface{ read() ([]byte, error) }
type keyFile struct{ dir, path string }

func (f keyFile) read() ([]byte, error) {
	path, err := externalPath(f.dir, f.path)
	if err != nil {
		return nil, errLocked
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() != 32 {
		return nil, errLocked
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errLocked
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, before) || !privateFile(file) {
		return nil, errLocked
	}
	b, err := io.ReadAll(io.LimitReader(file, 33))
	if err != nil || len(b) != 32 {
		return nil, errLocked
	}
	return b, nil
}

func masterKey(provider keyProvider, id identity) []byte {
	b, err := provider.read()
	if err != nil || len(b) != 32 || id.accepts(string(b)) || id.accepts("gather_admin_"+base64.RawURLEncoding.EncodeToString(b)) {
		return nil
	}
	return b
}

func gcm(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errLocked
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errLocked
	}
	// The standard library prepends a fresh random 96-bit nonce to each seal.
	return cipher.NewGCMWithRandomNonce(block)
}

func binding(c Channel, version int64, purpose string) []byte {
	b, _ := json.Marshal([]any{algorithm, purpose, c.ID, c.Account, c.Endpoint, c.EndpointVersion, version})
	return b
}

func (s *Service) seal(c Channel, version int64, plain []byte) (wrapped, ciphertext []byte, err error) {
	master, err := gcm(s.master)
	if err != nil {
		return nil, nil, err
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	data, err := gcm(key)
	if err != nil {
		return nil, nil, err
	}
	return master.Seal(nil, nil, key, binding(c, version, "wrap")), data.Seal(nil, nil, plain, binding(c, version, "data")), nil
}

func (s *Service) unseal(tx *sql.Tx, c Channel, k Credential) ([]byte, error) {
	if k.State == "revoked" || k.EndpointVersion != c.EndpointVersion {
		return nil, errLocked
	}
	var alg string
	var wrapped, body []byte
	err := tx.QueryRow("SELECT algorithm,wrapped_key,ciphertext FROM credentials WHERE channel=? AND version=? AND endpoint_version=? AND state=?", c.ID, k.Version, c.EndpointVersion, k.State).Scan(&alg, &wrapped, &body)
	if err != nil || alg != algorithm {
		return nil, errLocked
	}
	master, err := gcm(s.master)
	if err != nil {
		return nil, errLocked
	}
	key, err := master.Open(nil, nil, wrapped, binding(c, k.Version, "wrap"))
	if err != nil {
		return nil, errLocked
	}
	defer clear(key)
	data, err := gcm(key)
	if err != nil {
		return nil, errLocked
	}
	value, err := data.Open(nil, nil, body, binding(c, k.Version, "data"))
	if err != nil {
		return nil, errLocked
	}
	return value, nil
}

func (s *Service) checkKeys(tx *sql.Tx) error {
	for _, c := range s.channels {
		for _, k := range c.Credentials {
			if k.State == "revoked" {
				continue
			}
			plain, err := s.unseal(tx, c, k)
			if err != nil {
				return recoveryRequired
			}
			clear(plain)
		}
	}
	return nil
}

func (s *Service) validSecret(v string) bool {
	if strings.HasPrefix(v, appPrefix) || v == "" || len(v) > 8192 || s.id.accepts(v) || subtle.ConstantTimeCompare([]byte(v), s.master) == 1 {
		return false
	}
	for _, r := range v {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}
