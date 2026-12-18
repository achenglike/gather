package admin

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// SendState describes whether an outbound request may have reached the
// upstream. It is intentionally separate from the HTTP response status.
type SendState int

const (
	NotSent SendState = iota
	SentUnknown
)

// BusinessRoundTrip sends exactly one request to the target selected by the
// caller. It does not retry or follow redirects.
func (s *Service) BusinessRoundTrip(ctx context.Context, access Access, target Target, route string, method string, body []byte, headers http.Header) (*http.Response, SendState, error) {
	if method != http.MethodPost || (route != "chat/completions" && route != "responses") {
		return nil, NotSent, problem{400, "invalid_route"}
	}
	if err := ctx.Err(); err != nil {
		return nil, NotSent, err
	}
	s.mu.Lock()
	c, key, err := s.businessTargetLocked(access, target)
	s.mu.Unlock()
	if err != nil {
		return nil, NotSent, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, err := s.network.connect(dialCtx, c)
	cancel()
	if err != nil {
		return nil, NotSent, err
	}

	// Do not reuse probe permissions. A user can turn off directory checks
	// while leaving the application's business grant intact.
	check := func() (Credential, error) {
		if err := ctx.Err(); err != nil {
			return Credential{}, err
		}
		current, k, err := s.businessTargetLocked(access, target)
		if err != nil {
			return Credential{}, err
		}
		if current.PrivateIP != c.PrivateIP || current.Trust != c.Trust || k.Version != key.Version {
			return Credential{}, forbidden
		}
		return k, nil
	}
	s.mu.Lock()
	k, err := check()
	var auth string
	if err == nil {
		auth, err = s.bearer(ctx, c, k)
	}
	s.mu.Unlock()
	if err != nil {
		conn.Close()
		return nil, NotSent, err
	}
	var sent atomic.Bool
	guarded := &guardedConn{Conn: conn, sent: &sent, check: func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, err := check()
		return err
	}}
	endpoint := apiURL(c.Endpoint, route)
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		conn.Close()
		return nil, NotSent, problem{400, "invalid_request"}
	}
	req.GetBody = nil
	for key, values := range headers {
		canonical := http.CanonicalHeaderKey(key)
		if canonical != "Accept" && canonical != "Content-Type" {
			continue
		}
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("User-Agent", "Gather")
	req.Close = true
	tr := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 32 << 10,
		DialTLSContext:         func(context.Context, string, string) (net.Conn, error) { return guarded, nil },
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		conn.Close()
		if sent.Load() {
			return nil, SentUnknown, problem{503, "outcome_unknown"}
		}
		var p problem
		if errors.As(err, &p) {
			return nil, NotSent, p
		}
		return nil, NotSent, problem{502, "request_failed"}
	}
	// Do not expose the prepared request with its Authorization header.
	resp.Request = nil
	return resp, SentUnknown, nil
}

func (s *Service) businessTargetLocked(access Access, target Target) (Channel, Credential, error) {
	only := []Target{target}
	if err := s.recheck(access, target, Limits{only, only, only}); err != nil {
		return Channel{}, Credential{}, err
	}
	c := s.channels[target.ChannelID]
	for _, k := range c.Credentials {
		if k.State == "active" && k.EndpointVersion == target.EndpointVersion {
			return c, k, nil
		}
	}
	return Channel{}, Credential{}, forbidden
}
