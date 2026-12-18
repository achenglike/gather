package admin

import (
	"maps"
	"slices"
	"strings"
	"time"
)

// Target identifies one model at one approved endpoint.
type Target struct {
	ChannelID       string
	EndpointVersion int64
	Model           string
}

// Limits contains the exact targets allowed by each policy. Empty means deny.
type Limits struct {
	Instance, Alias, Models []Target
}

// Track interruptions separately from the persisted configuration. A request
// lives only in this process. Unchanged grants survive renames and edits to
// other channels. A removed grant gets a fresh revision when added again.
type appHistory struct {
	disabledAt int64
	grantedAt  map[string]int64
}

func (s *Service) recordAppChange(next application, revision int64) {
	old := s.apps[next.id]
	h := s.appHistory[next.id]
	if old.state == "enabled" && next.state == "disabled" {
		h.disabledAt = revision
	}
	if !maps.Equal(old.targets, next.targets) {
		grants := make(map[string]int64, len(next.targets))
		for id, endpoint := range next.targets {
			if old.targets[id] == endpoint {
				grants[id] = h.grantedAt[id]
			} else {
				grants[id] = revision
			}
		}
		h.grantedAt = grants
	}
	s.appHistory[next.id] = h
}

// Access holds the original upper bound for a single request, without its token.
type Access struct {
	appID        string
	tokenVersion int64
	revision     int64
	targets      []Target
}

func (a Access) ApplicationID() string { return a.appID }
func (a Access) Targets() []Target     { return slices.Clone(a.targets) }

func targetSet(targets []Target) map[Target]bool {
	set := make(map[Target]bool, len(targets))
	for _, t := range targets {
		set[t] = true
	}
	return set
}

// exclusion is shared by preview and business requests. Probe rights never
// authorize a business request. Neither path inspects the request body.
func (a application) exclusion(c Channel) string {
	version, ok := a.targets[c.ID]
	switch {
	case !ok:
		return "not_selected"
	case version != c.EndpointVersion:
		return "endpoint_changed"
	case !c.Enabled:
		return "disabled"
	case c.Trust == "pending":
		return "pending"
	case c.Business == "none" && c.Probe:
		return "probe_only"
	}
	if !slices.ContainsFunc(c.Credentials, func(k Credential) bool { return k.State == "active" && k.EndpointVersion == version }) {
		return "no_active_credential"
	}
	if c.Business == "none" || c.validatePolicy() != nil {
		return "business_denied"
	}
	return ""
}

func (s *Service) preview(a application, now time.Time) map[string]any {
	v := a.view(now)
	allowed := []grant{}
	excluded := make(map[string]string)
	for _, id := range slices.Sorted(maps.Keys(s.channels)) {
		c := s.channels[id]
		reason := a.exclusion(c)
		if !s.Ready() {
			reason = "recovery_required"
		} else if v.State != "enabled" {
			reason = "app_" + v.State
		}
		if reason != "" {
			excluded[id] = reason
			continue
		}
		allowed = append(allowed, grant{id, c.EndpointVersion})
	}
	return map[string]any{"version": s.revision, "application": v, "allowed": allowed, "excluded": excluded}
}

func (s *Service) permits(a application, t Target) bool {
	c, ok := s.channels[t.ChannelID]
	return ok && c.EndpointVersion == t.EndpointVersion && strings.TrimSpace(t.Model) != "" && a.exclusion(c) == ""
}

// Authorize authenticates and filters a snapshot of model candidates without I/O.
func (s *Service) Authorize(headers []string, limits Limits) (Access, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authorize(headers, limits)
}

func (s *Service) authorize(headers []string, limits Limits) (Access, error) {
	a, err := s.authenticate(headers)
	if err != nil {
		return Access{}, err
	}
	access := Access{appID: a.id, tokenVersion: a.tokenVersion, revision: s.revision}
	instance, models := targetSet(limits.Instance), targetSet(limits.Models)
	for _, t := range limits.Alias {
		if instance[t] && models[t] && s.permits(a, t) {
			delete(instance, t) // Keep the first occurrence in alias order.
			access.targets = append(access.targets, t)
		}
	}
	if len(access.targets) == 0 {
		return Access{}, forbidden
	}
	return access, nil
}

// Recheck must run before every send, using the current limits for the same request.
func (s *Service) Recheck(access Access, target Target, current Limits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recheck(access, target, current)
}

func (s *Service) recheck(access Access, target Target, current Limits) error {
	if !s.Ready() {
		return recoveryRequired
	}
	a := s.apps[access.appID]
	h := s.appHistory[access.appID]
	if a.tokenVersion != access.tokenVersion || a.status(s.now()) != "enabled" || h.disabledAt > access.revision {
		return unauthorized
	}
	if h.grantedAt[target.ChannelID] > access.revision || s.businessStoppedAt[target.ChannelID] > access.revision {
		return forbidden
	}
	if !slices.Contains(access.targets, target) || !s.permits(a, target) {
		return forbidden
	}
	if !slices.Contains(current.Instance, target) || !slices.Contains(current.Alias, target) || !slices.Contains(current.Models, target) {
		return forbidden
	}
	return nil
}

// Catalog takes one consistent snapshot without probing the site. Presence
// means authorized. The value only reports whether directory evidence is fresh.
func (s *Service) Catalog(headers []string, limits Limits) (map[Target]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	access, err := s.authorize(headers, limits)
	if err != nil && err != forbidden {
		return nil, err
	}
	result := make(map[Target]bool, len(access.targets))
	now := s.now()
	for _, target := range access.targets {
		for _, key := range s.channels[target.ChannelID].Credentials {
			if key.State == "active" && key.EndpointVersion == target.EndpointVersion {
				age := now.Sub(time.UnixMilli(key.CheckedAt))
				result[target] = key.Result == "ok" && age >= 0 && age < evidenceTTL
				break
			}
		}
	}
	return result, nil
}
