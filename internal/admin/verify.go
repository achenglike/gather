package admin

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const (
	checkTimeout = 5 * time.Second
	maxDirectory = 1 << 20
)

type outcome struct {
	result string
	count  int
}

func parseDirectory(r io.Reader) (outcome, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxDirectory+1))
	if err != nil {
		return outcome{}, problem{502, "read_failed"}
	}
	if len(b) > maxDirectory {
		return outcome{}, problem{502, "directory_too_large"}
	}
	var document struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	invalid := problem{502, "invalid_directory"}
	if json.Unmarshal(b, &document) != nil || document.Data == nil {
		return outcome{}, invalid
	}
	for _, item := range document.Data {
		if strings.TrimSpace(item.ID) == "" {
			return outcome{}, invalid
		}
	}
	if len(document.Data) == 0 {
		return outcome{}, problem{422, "empty_directory"}
	}
	return outcome{"ok", len(document.Data)}, nil
}

func (s *Service) authorized(ctx context.Context, id string, version, key int64) (Channel, Credential, error) {
	if err := ctx.Err(); err != nil {
		return Channel{}, Credential{}, err
	}
	if !s.Ready() {
		return Channel{}, Credential{}, recoveryRequired
	}
	c, ok := s.channels[id]
	if !ok {
		return Channel{}, Credential{}, missing
	}
	if c.Version != version {
		return Channel{}, Credential{}, conflict
	}
	if !c.Enabled || !c.Probe {
		return Channel{}, Credential{}, forbidden
	}
	k, err := c.credential(key)
	if err != nil {
		return Channel{}, Credential{}, err
	}
	return c, *k, nil
}

// Acquire the secret only after the destination and TLS peer are known.
// The version covers endpoint, permissions and the selected credential.
func (s *Service) authorization(ctx context.Context, c Channel, key int64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, k, err := s.authorized(ctx, c.ID, c.Version, key)
	if err != nil {
		return "", err
	}
	return s.bearer(ctx, current, k)
}

// The caller holds mu and has checked either probe or business permission.
func (s *Service) bearer(ctx context.Context, current Channel, k Credential) (string, error) {
	var plain []byte
	err := s.db.Transaction(ctx, func(tx *sql.Tx) error {
		var err error
		plain, err = s.unseal(tx, current, k)
		return err
	})
	defer clear(plain)
	if err != nil {
		if errors.Is(err, errLocked) && ctx.Err() == nil {
			s.block("credential_unavailable")
		}
		return "", recoveryRequired
	}
	return "Bearer " + string(plain), nil
}

// Recheck at the first HTTP write, including cancellation while the
// transport was preparing the request. No lock is held during network I/O.
type guardedConn struct {
	net.Conn
	check func() error
	sent  *atomic.Bool
}

func (c *guardedConn) Write(b []byte) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	// Once a TLS write starts even an error cannot rule out delivery.
	if c.sent != nil {
		c.sent.Store(true)
	}
	return c.Conn.Write(b)
}

func (s *Service) directory(ctx context.Context, c Channel, key int64) (outcome, error) {
	conn, err := s.network.connect(ctx, c)
	if err != nil {
		return outcome{}, err
	}
	defer conn.Close()
	auth, err := s.authorization(ctx, c, key)
	if err != nil {
		return outcome{}, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", directoryURL(c.Endpoint), nil)
	if err != nil {
		return outcome{}, invalidEndpoint
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Gather")
	req.Close = true
	guarded := &guardedConn{Conn: conn, check: func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, _, err := s.authorized(ctx, c.ID, c.Version, key)
		return err
	}}
	// One fresh HTTP/1 connection. RoundTrip does not follow redirects.
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return guarded, nil },
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return outcome{}, problem{502, "request_failed"}
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 200:
		return parseDirectory(resp.Body)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return outcome{}, problem{502, "redirect_refused"}
	case resp.StatusCode == 401:
		return outcome{}, problem{502, "upstream_unauthorized"}
	case resp.StatusCode == 429:
		return outcome{}, problem{429, "upstream_limited"}
	default:
		return outcome{}, problem{502, "upstream_status"}
	}
}

func (s *Service) verify(parent context.Context, id string, version, key int64) (Channel, error) {
	s.mu.Lock()
	c, _, err := s.authorized(parent, id, version, key)
	if err != nil {
		s.mu.Unlock()
		return Channel{}, err
	}
	if s.inflight[id] != nil {
		s.mu.Unlock()
		return Channel{}, problem{409, "check_in_progress"}
	}
	ctx, cancel := context.WithTimeout(parent, s.timeout)
	s.inflight[id] = cancel
	s.mu.Unlock()
	defer cancel()

	result, checkErr := s.directory(ctx, c, key)
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inflight, id)
	if _, _, err = s.authorized(parent, id, version, key); err != nil {
		return Channel{}, err
	}
	if ctx.Err() == context.DeadlineExceeded {
		checkErr = problem{504, "check_timeout"}
	}
	if checkErr != nil {
		p, ok := checkErr.(problem)
		if !ok {
			return Channel{}, checkErr
		}
		result = outcome{result: p.code}
	}
	c, err = s.edit(id, version)
	if err != nil {
		return Channel{}, err
	}
	k, err := c.credential(key)
	if err != nil {
		return Channel{}, err
	}
	k.CheckedAt = s.now().UnixMilli()
	k.CheckedVersion = c.Version + 1
	k.Result, k.Models = result.result, result.count
	saved, err := s.commit(parent, c, "verify", key, false, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE credentials SET checked_at=?,checked_version=?,result=?,models=? WHERE channel=? AND version=? AND state=?", k.CheckedAt, k.CheckedVersion, k.Result, k.Models, id, key, k.State)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return conflict
		}
		return nil
	})
	if err != nil {
		return Channel{}, err
	}
	return saved, checkErr
}
