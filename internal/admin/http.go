package admin

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/achenglike/gather/internal/store"
)

type Service struct {
	network           network
	timeout           time.Duration
	master            []byte
	now               func() time.Time
	db                *store.Store
	id                identity
	blocked           atomic.Bool
	mu                sync.Mutex
	channels          map[string]Channel
	apps              map[string]application
	appHistory        map[string]appHistory
	businessStoppedAt map[string]int64
	inflight          map[string]context.CancelFunc
	reason            string
	recoveryID        string
	revision          int64
}

func New(ctx context.Context, db *store.Store, dir, master string, enabled bool) (*Service, error) {
	return newService(ctx, db, dir, master, enabled, defaultNetwork())
}

func newService(ctx context.Context, db *store.Store, dir, master string, enabled bool, outbound network) (*Service, error) {
	s := &Service{
		db: db, network: outbound, timeout: checkTimeout, now: time.Now,
		inflight:          make(map[string]context.CancelFunc),
		appHistory:        make(map[string]appHistory),
		businessStoppedAt: make(map[string]int64),
	}
	if enabled || master != "" {
		id, err := readIdentity(ctx, db)
		if err != nil && (enabled || err != errMissing) {
			return nil, err
		}
		if enabled {
			s.id = id
		}
		if master != "" {
			s.master = masterKey(keyFile{dir, master}, id)
		}
	}
	err := db.Transaction(ctx, func(tx *sql.Tx) error {
		var err error
		s.channels, err = loadChannels(tx)
		if err != nil {
			return err
		}
		s.apps, err = loadApplications(tx, s.channels, "")
		if err != nil {
			return err
		}
		if s.checkKeys(tx) != nil {
			s.block("credential_unavailable")
		}
		return tx.QueryRow("SELECT coalesce(max(revision),0) FROM audit").Scan(&s.revision)
	})
	if err != nil {
		return nil, store.ErrState
	}
	if s.Ready() && db.Unclean && (len(s.channels) > 0 || len(s.apps) > 0) {
		s.block("unclean_shutdown")
	}
	return s, nil
}

func (s *Service) Ready() bool { return !s.blocked.Load() }

type problem struct {
	status int
	code   string
}

func (p problem) Error() string   { return p.code }
func (p problem) StatusCode() int { return p.status }

func randomID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := randomID()
	w.Header().Set("X-Request-ID", id)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	result, err := s.handle(r)
	if err != nil {
		p, ok := err.(problem)
		if !ok {
			p = problem{503, "state_unavailable"}
		}
		w.WriteHeader(p.status)
		result = map[string]string{"error": p.code, "request_id": id}
	}
	json.NewEncoder(w).Encode(result)
}

func (s *Service) handle(r *http.Request) (any, error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || !s.id.accepts(auth[0][7:]) {
		return nil, problem{401, "unauthorized"}
	}
	if r.Header.Values("Origin") != nil || r.Header.Values("Referer") != nil || r.Header.Values("Sec-Fetch-Site") != nil {
		return nil, problem{403, "browser_forbidden"}
	}
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.IsAbs() {
		return nil, problem{400, "invalid_target"}
	}
	if r.URL.Path == appRoute || strings.HasPrefix(r.URL.Path, appRoute+"/") {
		return s.appRequest(r)
	}
	ctx := r.Context()
	switch r.URL.Path {
	case "/admin/v1/recovery":
		if r.Method == "GET" {
			s.mu.Lock()
			defer s.mu.Unlock()
			return map[string]any{
				"version":     s.revision,
				"recovery_id": s.recoveryID,
				"reason":      s.reason,
				"blocked":     !s.Ready(),
				"channels":    s.list(),
				"access_keys": s.appList(),
			}, nil
		}
	case "/admin/v1/recovery/confirm":
		if r.Method == "POST" {
			version, err := match(r)
			if err != nil {
				return nil, err
			}
			var in struct {
				ID string `json:"recovery_id"`
			}
			if err := decode(r, &in); err != nil {
				return nil, err
			}
			if in.ID == "" {
				return nil, problem{400, "recovery_id_required"}
			}
			return s.confirm(ctx, version, in.ID)
		}
	case "/admin/v1/channels":
		switch r.Method {
		case "GET":
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.list(), nil
		case "POST":
			var in registration
			if err := decode(r, &in); err != nil {
				return nil, err
			}
			return s.create(ctx, in)
		}
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/admin/v1/channels/")
	if !ok {
		return nil, missing
	}
	parts := strings.Split(path, "/")
	id := parts[0]
	if len(parts) >= 2 && parts[1] == "credentials" && r.Method == "POST" {
		return s.credentialRequest(r, parts)
	}
	if len(parts) == 1 && r.Method == "GET" {
		s.mu.Lock()
		defer s.mu.Unlock()
		c, ok := s.channels[id]
		if !ok {
			return nil, missing
		}
		return c, nil
	}
	if len(parts) == 1 && r.Method == "PATCH" {
		version, err := match(r)
		if err != nil {
			return nil, err
		}
		var p patch
		if err := decode(r, &p); err != nil {
			return nil, err
		}
		return s.update(ctx, id, version, p)
	}
	return nil, missing
}

func (s *Service) list() []Channel {
	result := make([]Channel, 0, len(s.channels))
	for _, id := range slices.Sorted(maps.Keys(s.channels)) {
		result = append(result, s.channels[id])
	}
	return result
}

func match(r *http.Request) (int64, error) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		return 0, problem{428, "version_required"}
	}
	v := values[0]
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if len(values) != 1 || err != nil || n < 1 || strconv.FormatInt(n, 10) != v {
		return 0, problem{400, "invalid_version"}
	}
	return n, nil
}

func decode(r *http.Request, dst any) error {
	reader := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 32<<10))
	reader.DisallowUnknownFields()
	if reader.Decode(dst) != nil || reader.Decode(new(any)) != io.EOF {
		return problem{400, "invalid_body"}
	}
	return nil
}
