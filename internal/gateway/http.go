package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/achenglike/gather/internal/admin"
)

const (
	maxRequestBytes  = 8 << 20
	maxResponseBytes = 32 << 20
	RequestTimeout   = 5 * time.Minute
)

type backend interface {
	Catalog([]string, admin.Limits) (map[admin.Target]bool, error)
	Authorize([]string, admin.Limits) (admin.Access, error)
	Recheck(admin.Access, admin.Target, admin.Limits) error
	BusinessRoundTrip(context.Context, admin.Access, admin.Target, string, string, []byte, http.Header) (*http.Response, admin.SendState, error)
}

// The alias mapping is fixed at startup. Observations never grant access.
type Service struct {
	admin        backend
	aliases      map[string]Alias
	limits       admin.Limits
	log          *slog.Logger
	firstOutput  time.Duration
	observations sync.Map // admin.Target -> latest local observation
}

func New(cfg Config, service backend, log *slog.Logger) *Service {
	s := &Service{admin: service, log: log, aliases: make(map[string]Alias), firstOutput: 60 * time.Second}
	var all []admin.Target
	for _, a := range cfg.Aliases {
		a.Protocols = slices.Clone(a.Protocols)
		s.aliases[a.Name] = a
		all = append(all, a.target())
	}
	s.limits = admin.Limits{Instance: all, Models: all, Alias: all}
	return s
}

func (a Alias) target() admin.Target {
	return admin.Target{ChannelID: a.ChannelID, EndpointVersion: a.EndpointVersion, Model: a.Model}
}

type gatewayProblem struct {
	status int
	code   string
}

func (p gatewayProblem) Error() string   { return p.code }
func (p gatewayProblem) StatusCode() int { return p.status }

var unknown = gatewayProblem{503, "outcome_unknown"}

// Only internal typed problems carry public codes. Never format a transport
// error, request URL, or upstream response into the client's error.
func problemFor(err error) gatewayProblem {
	var p interface {
		error
		StatusCode() int
	}
	if errors.As(err, &p) {
		return gatewayProblem{p.StatusCode(), p.Error()}
	}
	return gatewayProblem{502, "upstream_unavailable"}
}

type observation struct {
	success bool
	at      time.Time
}

type attempt struct {
	w                     http.ResponseWriter
	id, protocol, outcome string
	expectedChoices       int
	committed             bool
	check                 func() error
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var b [16]byte
	rand.Read(b[:])
	a := &attempt{w: w, id: hex.EncodeToString(b[:]), outcome: "REJECTED"}
	w.Header().Set("X-Request-ID", a.id)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	err := s.handle(a, r)
	var reason string
	if err != nil && !a.committed && r.Context().Err() == nil {
		p := problemFor(err)
		reason = p.code
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(p.status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": p.code, "request_id": a.id})
	}
	s.log.Info("gateway_request", "request_id", a.id, "protocol", a.protocol, "outcome", a.outcome, "reason", reason, "committed", a.committed, "interrupted", err != nil && a.committed)
	if err != nil && a.committed {
		// Returning normally terminates HTTP chunking cleanly, even for a
		// truncated stream. Abort so the client sees a transport interruption.
		panic(http.ErrAbortHandler)
	}
}

func (s *Service) handle(a *attempt, r *http.Request) error {
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.IsAbs() {
		return gatewayProblem{400, "invalid_target"}
	}
	var route string
	switch r.URL.Path {
	case "/v1/models":
		a.protocol = "models"
	case "/v1/chat/completions":
		a.protocol = ProtocolChat
		route = "chat/completions"
	case "/v1/responses":
		a.protocol = ProtocolResponses
		route = "responses"
	default:
		return gatewayProblem{404, "not_found"}
	}
	auth := r.Header.Values("Authorization")
	if route == "" {
		if r.Method != "GET" {
			return gatewayProblem{405, "method_not_allowed"}
		}
		return s.models(a, auth)
	}
	// Capture the upper bound before reading a potentially slow upload.
	access, err := s.admin.Authorize(auth, s.limits)
	if err != nil && problemFor(err).status != 403 {
		return err
	}
	if r.Method != "POST" {
		return gatewayProblem{405, "method_not_allowed"}
	}
	if !mediaType(r.Header, "application/json") || r.Header.Get("Content-Encoding") != "" {
		return gatewayProblem{400, "json_required"}
	}
	body, readErr := io.ReadAll(http.MaxBytesReader(a.w, r.Body, maxRequestBytes))
	if readErr != nil {
		return gatewayProblem{400, "invalid_or_oversized_request"}
	}
	fields, name, parseErr := parseRequest(body)
	if parseErr != nil {
		return parseErr
	}
	alias, ok := s.aliases[name]
	if !ok {
		return gatewayProblem{404, "model_not_found"}
	}
	if err != nil {
		return err
	}
	target := alias.target()
	only := []admin.Target{target}
	current := admin.Limits{Instance: only, Models: only, Alias: only}
	a.check = func() error { return s.admin.Recheck(access, target, current) }
	if err := a.check(); err != nil {
		return err
	}
	upstream, stream, err := a.prepareRequest(fields, alias)
	if err != nil {
		return err
	}
	return s.generate(a, r, access, target, route, upstream, stream)
}

func (s *Service) generate(a *attempt, r *http.Request, access admin.Access, target admin.Target, route string, upstream []byte, stream bool) error {
	ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
	defer cancel()
	headers := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
	if stream {
		headers.Set("Accept", "text/event-stream")
	}
	timer := time.AfterFunc(s.firstOutput, cancel)
	defer timer.Stop()
	resp, state, err := s.admin.BusinessRoundTrip(ctx, access, target, route, "POST", upstream, headers)
	a.outcome = "NOT_SENT"
	if state == admin.SentUnknown {
		a.outcome = "SENT_UNKNOWN"
	}
	if err != nil {
		if r.Context().Err() == nil && problemFor(err).status >= 500 {
			s.observations.Store(target, observation{at: time.Now()})
		}
		if state == admin.SentUnknown {
			return unknown
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		// A status code alone cannot establish whether generation started.
		a.outcome = "UPSTREAM_ERROR"
		if resp.StatusCode != 400 && resp.StatusCode != 422 {
			s.observations.Store(target, observation{at: time.Now()})
		}
		switch resp.StatusCode {
		case 400, 422:
			return gatewayProblem{400, "upstream_rejected"}
		case 401, 403:
			return gatewayProblem{502, "upstream_unauthorized"}
		case 429:
			return gatewayProblem{503, "upstream_limited"}
		default:
			a.outcome = "SENT_UNKNOWN"
			return unknown
		}
	}
	if !mediaType(resp.Header, headers.Get("Accept")) {
		s.observations.Store(target, observation{at: time.Now()})
		return unknown
	}
	if stream {
		err = a.stream(resp.Body, timer)
	} else {
		if !timer.Stop() {
			return unknown
		}
		err = a.forwardJSON(resp.Body)
	}
	if a.outcome == "COMPLETED" {
		// Local delivery failures do not refresh the upstream's status.
		if err == nil {
			s.observations.Store(target, observation{success: true, at: time.Now()})
		}
	} else if r.Context().Err() == nil {
		s.observations.Store(target, observation{at: time.Now()})
	}
	return err
}

func mediaType(h http.Header, want string) bool {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return len(h.Values("Content-Type")) == 1 && err == nil && mt == want
}

type modelItem struct {
	ID        string   `json:"id"`
	Object    string   `json:"object"`
	OwnedBy   string   `json:"owned_by"`
	Protocols []string `json:"protocols"`
	Status    string   `json:"status"`
}

func (s *Service) models(a *attempt, headers []string) error {
	catalog, err := s.admin.Catalog(headers, s.limits)
	if err != nil {
		return err
	}
	items := []modelItem{}
	for _, alias := range s.aliases {
		target := alias.target()
		fresh, allowed := catalog[target]
		if !allowed {
			continue
		}
		if value, ok := s.observations.Load(target); ok {
			last := value.(observation)
			fresh = last.success && time.Since(last.at) < 5*time.Minute
		}
		status := "configured"
		if !fresh {
			status = "unavailable"
		}
		items = append(items, modelItem{alias.Name, "model", "gather", alias.Protocols, status})
	}
	slices.SortFunc(items, func(a, b modelItem) int { return strings.Compare(a.ID, b.ID) })
	a.w.Header().Set("Content-Type", "application/json")
	a.outcome = "LOCAL"
	a.committed = true
	return json.NewEncoder(a.w).Encode(map[string]any{"object": "list", "data": items})
}
