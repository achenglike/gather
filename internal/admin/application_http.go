package admin

import (
	"context"
	"crypto/rand"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

const appRoute = "/admin/v1/access-keys"

type grant struct {
	ChannelID       string `json:"channel_id"`
	EndpointVersion int64  `json:"endpoint_version"`
}

type appView struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	State        string  `json:"state"`
	ExpiresAt    string  `json:"expires_at,omitempty"`
	TokenVersion int64   `json:"token_version"`
	Targets      []grant `json:"targets"`
}

func (a application) view(now time.Time) appView {
	v := appView{ID: a.id, Name: a.name, State: a.status(now), TokenVersion: a.tokenVersion, ExpiresAt: a.expiry(), Targets: []grant{}}
	for _, id := range slices.Sorted(maps.Keys(a.targets)) {
		v.Targets = append(v.Targets, grant{id, a.targets[id]})
	}
	return v
}

func (s *Service) appList() []appView {
	now := s.now()
	out := make([]appView, 0, len(s.apps))
	for _, id := range slices.Sorted(maps.Keys(s.apps)) {
		out = append(out, s.apps[id].view(now))
	}
	return out
}

type appInput struct {
	name    *string
	expires *time.Time
	targets []grant
}

func readAppInput(r *http.Request, create bool) (appInput, error) {
	var in appInput
	invalid := problem{400, "invalid_body"}
	var fields map[string]jsontext.Value
	if json.UnmarshalRead(http.MaxBytesReader(nil, r.Body, 32<<10), &fields) != nil || len(fields) == 0 {
		return in, invalid
	}
	for k, raw := range fields {
		if raw.Kind() == 'n' {
			return in, invalid
		}
		switch k {
		case "name":
			if json.Unmarshal(raw, &in.name) != nil || !validName(*in.name) {
				return in, invalid
			}
		case "expires_at":
			if !create || json.Unmarshal(raw, &in.expires) != nil {
				return in, invalid
			}
		case "targets":
			if json.Unmarshal(raw, &in.targets, json.RejectUnknownMembers(true)) != nil {
				return in, invalid
			}
		default:
			return in, invalid
		}
	}
	if create && in.name == nil {
		return in, invalid
	}
	return in, nil
}

func (s *Service) appRequest(r *http.Request) (any, error) {
	path := strings.TrimPrefix(r.URL.Path, appRoute)
	id, action, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if path != "" && (id == "" || strings.HasSuffix(path, "/")) {
		return nil, missing
	}
	if r.Method == "GET" && action == "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if id == "" {
			return map[string]any{"version": s.revision, "access_keys": s.appList()}, nil
		}
		a, ok := s.apps[id]
		if !ok {
			return nil, missing
		}
		return s.preview(a, s.now()), nil
	}
	switch {
	case r.Method == "POST" && id == "":
		action = "create"
	case r.Method == "PATCH" && id != "" && action == "":
		action = "update"
	case r.Method == "POST" && id != "" && (action == "enable" || action == "disable" || action == "rotate" || action == "revoke"):
	default:
		return nil, missing
	}
	version, err := match(r)
	if err != nil {
		return nil, err
	}
	var in appInput
	if action == "create" || action == "update" {
		in, err = readAppInput(r, action == "create")
		if err != nil {
			return nil, err
		}
	} else if b, err := io.ReadAll(io.LimitReader(r.Body, 1)); err != nil || len(b) != 0 {
		return nil, problem{400, "invalid_body"}
	}

	return s.changeApplication(r.Context(), id, action, version, in)
}

func (s *Service) changeApplication(ctx context.Context, id, action string, version int64, in appInput) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version != s.revision {
		return nil, conflict
	}
	now := s.now()
	a, exists := s.apps[id]
	if action == "create" {
		a = application{id: randomID(), state: "enabled", targets: make(map[string]int64)}
		if in.expires != nil {
			if !in.expires.After(now) || in.expires.UTC().Year() > 9999 {
				return nil, problem{400, "invalid_expiry"}
			}
			a.expires = in.expires.UTC()
		}
	} else if !exists {
		return nil, missing
	} else if a.state == "revoked" || a.status(now) == "expired" && action != "revoke" {
		return nil, problem{409, "inactive_application"}
	}

	restrict := action == "disable" || action == "revoke"
	recoverySafe := restrict
	if in.name != nil {
		a.name = *in.name
	}
	if in.targets != nil {
		targets := make(map[string]int64, len(in.targets))
		for _, g := range in.targets {
			c, ok := s.channels[g.ChannelID]
			if !ok || targets[g.ChannelID] != 0 {
				return nil, problem{400, "invalid_target"}
			}
			if c.EndpointVersion != g.EndpointVersion {
				return nil, problem{409, "confirm_endpoint"}
			}
			targets[g.ChannelID] = g.EndpointVersion
		}
		restrict = !isSubset(a.targets, targets)
		recoverySafe = restrict && in.name == nil && isSubset(targets, a.targets)
		a.targets = targets
	}
	if !s.Ready() && !recoverySafe {
		return nil, recoveryRequired
	}
	var token string
	switch action {
	case "disable":
		a.state = "disabled"
	case "enable":
		a.state = "enabled"
	case "revoke":
		a.state = "revoked"
		a.digest = nil
	case "create", "rotate":
		var random [32]byte
		rand.Read(random[:])
		token = a.issue(random)
	}
	if err := s.commitApplication(ctx, a, action, restrict); err != nil {
		return nil, err
	}
	out := map[string]any{"version": s.revision, "application": a.view(now)}
	if token != "" {
		out["token"] = token
	}
	return out, nil
}

func isSubset(next, old map[string]int64) bool {
	for id, v := range next {
		if old[id] != v {
			return false
		}
	}
	return true
}
