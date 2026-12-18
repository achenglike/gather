package admin

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

type Credential struct {
	Version         int64  `json:"version"`
	EndpointVersion int64  `json:"endpoint_version"`
	State           string `json:"state"`
	CheckedAt       int64  `json:"checked_at,omitempty"`
	CheckedVersion  int64  `json:"checked_version,omitempty"`
	Result          string `json:"result,omitempty"`
	Models          int    `json:"models"`
}

// Channel is a committed snapshot. Secret material is never loaded into it.
type Channel struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Account         string       `json:"account"`
	Endpoint        string       `json:"endpoint"`
	EndpointVersion int64        `json:"endpoint_version"`
	Trust           string       `json:"trust"`
	Enabled         bool         `json:"enabled"`
	Probe           bool         `json:"probe"`
	Business        string       `json:"business"`
	PrivateIP       string       `json:"private_ip"`
	Version         int64        `json:"version"`
	Credentials     []Credential `json:"credentials"`
}

const channelFields = "id,name,account,endpoint,endpoint_version,trust,enabled,probe,business,private_ip,version"

func loadChannels(tx *sql.Tx) (map[string]Channel, error) {
	rows, err := tx.Query("SELECT " + channelFields + " FROM channels")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := make(map[string]Channel)
	for rows.Next() {
		var c Channel
		if err := rows.Scan(&c.ID, &c.Name, &c.Account, &c.Endpoint, &c.EndpointVersion, &c.Trust, &c.Enabled, &c.Probe, &c.Business, &c.PrivateIP, &c.Version); err != nil {
			return nil, err
		}
		c.Credentials = []Credential{}
		channels[c.ID] = c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	keys, err := tx.Query("SELECT channel,version,endpoint_version,state,checked_at,checked_version,result,models FROM credentials ORDER BY channel,version")
	if err != nil {
		return nil, err
	}
	defer keys.Close()
	for keys.Next() {
		var id string
		var k Credential
		if err := keys.Scan(&id, &k.Version, &k.EndpointVersion, &k.State, &k.CheckedAt, &k.CheckedVersion, &k.Result, &k.Models); err != nil {
			return nil, err
		}
		c, ok := channels[id]
		if !ok {
			return nil, problem{503, "invalid_binding"}
		}
		c.Credentials = append(c.Credentials, k)
		channels[id] = c
	}
	return channels, keys.Err()
}

type registration struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

type patch struct {
	Name      *string `json:"name"`
	Endpoint  *string `json:"endpoint"`
	Trust     *string `json:"trust"`
	Enabled   *bool   `json:"enabled"`
	Probe     *bool   `json:"probe"`
	Business  *string `json:"business"`
	PrivateIP *string `json:"private_ip"`
	Confirm   int64   `json:"endpoint_version"`
}

var (
	conflict         = problem{409, "version_conflict"}
	missing          = problem{404, "not_found"}
	forbidden        = problem{403, "permission_denied"}
	recoveryRequired = problem{503, "recovery_required"}
)

func validName(name string) bool {
	return len(name) <= 128 && strings.TrimSpace(name) != "" && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (s *Service) create(ctx context.Context, in registration) (Channel, error) {
	if !validName(in.Name) {
		return Channel{}, problem{400, "invalid_name"}
	}
	endpoint, err := normalize(in.Endpoint)
	if err != nil {
		return Channel{}, err
	}
	c := Channel{
		ID: randomID(), Account: randomID(), Name: in.Name,
		Endpoint: endpoint, EndpointVersion: 1, Enabled: true,
		Trust: "pending", Business: "none", Credentials: []Credential{},
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Ready() {
		return Channel{}, recoveryRequired
	}
	return s.commit(ctx, c, "create", 0, false, nil)
}

func (s *Service) edit(id string, version int64) (Channel, error) {
	c, ok := s.channels[id]
	if !ok {
		return Channel{}, missing
	}
	if c.Version != version {
		return Channel{}, conflict
	}
	c.Credentials = slices.Clone(c.Credentials)
	return c, nil
}

func (s *Service) update(ctx context.Context, id string, version int64, p patch) (Channel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.edit(id, version)
	if err != nil {
		return Channel{}, err
	}
	if p == (patch{}) {
		return Channel{}, problem{400, "empty_patch"}
	}
	old := c
	if p.Name != nil {
		if !validName(*p.Name) {
			return Channel{}, problem{400, "invalid_name"}
		}
		c.Name = *p.Name
	}
	if p.Endpoint != nil {
		address, err := normalize(*p.Endpoint)
		if err != nil {
			return Channel{}, err
		}
		if address != c.Endpoint {
			c.Endpoint = address
			c.EndpointVersion++
			c.Trust, c.Probe, c.Business, c.PrivateIP = "pending", false, "none", ""
			for i := range c.Credentials {
				c.Credentials[i].State = "revoked"
			}
		}
	}
	if p.Enabled != nil {
		c.Enabled = *p.Enabled
	}
	if !c.Enabled {
		c.Probe, c.Business, c.PrivateIP = false, "none", ""
	}
	if p.Trust != nil || p.Probe != nil || p.Business != nil || p.PrivateIP != nil {
		if p.Confirm != c.EndpointVersion || old.EndpointVersion != c.EndpointVersion {
			return Channel{}, problem{409, "confirm_endpoint"}
		}
		if p.Trust != nil && *p.Trust != c.Trust {
			c.Trust = *p.Trust
			c.Business, c.PrivateIP = "none", ""
		}
		if p.Probe != nil {
			c.Probe = *p.Probe
		}
		if p.Business != nil {
			c.Business = *p.Business
		}
		if p.PrivateIP != nil {
			c.PrivateIP = *p.PrivateIP
		}
	}
	if err := c.validatePolicy(); err != nil {
		return Channel{}, err
	}
	if !s.Ready() && (p.Enabled == nil || *p.Enabled || p.Name != nil || p.Endpoint != nil || p.Trust != nil) {
		return Channel{}, recoveryRequired
	}
	critical := old.Enabled && !c.Enabled || old.Probe && !c.Probe ||
		old.Business != "none" && old.Business != c.Business ||
		old.PrivateIP != "" && old.PrivateIP != c.PrivateIP ||
		old.EndpointVersion != c.EndpointVersion
	var extra func(*sql.Tx) error
	if c.EndpointVersion != old.EndpointVersion {
		extra = func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE credentials SET state='revoked',wrapped_key=NULL WHERE channel=?", id)
			return err
		}
	}
	return s.commit(ctx, c, "update", 0, critical, extra)
}

func (c Channel) validatePolicy() error {
	switch c.Trust {
	case "pending", "public", "trusted", "owned":
	default:
		return problem{400, "invalid_trust"}
	}
	if !c.Enabled && (c.Probe || c.Business != "none" || c.PrivateIP != "") {
		return forbidden
	}
	if c.PrivateIP != "" {
		ip, err := netip.ParseAddr(c.PrivateIP)
		if err != nil || !ip.IsPrivate() || ip.Unmap().String() != c.PrivateIP || !allowed(ip, c) {
			return problem{400, "invalid_private_ip"}
		}
	}
	switch c.Business {
	case "none":
		return nil
	case "private":
		if c.Trust != "owned" && c.Trust != "trusted" {
			return forbidden
		}
	case "public":
		if c.Trust == "pending" {
			return forbidden
		}
	default:
		return problem{400, "invalid_business"}
	}
	for _, k := range c.Credentials {
		if k.State == "active" && k.EndpointVersion == c.EndpointVersion {
			return nil
		}
	}
	return forbidden
}

// commit is called under mu. Only publish the new immutable snapshot after
// both the change and its audit event have been durably committed.
func (s *Service) commit(ctx context.Context, c Channel, action string, key int64, critical bool, extra func(*sql.Tx) error) (Channel, error) {
	if cancel := s.inflight[c.ID]; cancel != nil {
		cancel()
	}
	c.Version++
	var revision int64
	err := s.db.Transaction(ctx, func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		if c.Version == 1 {
			res, err = tx.Exec("INSERT INTO channels("+channelFields+") VALUES(?,?,?,?,?,?,?,?,?,?,?)", c.ID, c.Name, c.Account, c.Endpoint, c.EndpointVersion, c.Trust, c.Enabled, c.Probe, c.Business, c.PrivateIP, c.Version)
		} else {
			res, err = tx.Exec("UPDATE channels SET name=?,endpoint=?,endpoint_version=?,trust=?,enabled=?,probe=?,business=?,private_ip=?,version=? WHERE id=? AND version=?", c.Name, c.Endpoint, c.EndpointVersion, c.Trust, c.Enabled, c.Probe, c.Business, c.PrivateIP, c.Version, c.ID, c.Version-1)
		}
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return conflict
		}
		if extra != nil {
			if err := extra(tx); err != nil {
				return err
			}
		}
		res, err = tx.Exec("INSERT INTO audit(action,channel,version,credential) VALUES(?,?,?,?)", action, c.ID, c.Version, key)
		if err != nil {
			return err
		}
		revision, err = res.LastInsertId()
		return err
	})
	if err != nil {
		if err == errLocked && ctx.Err() == nil {
			s.block("credential_unavailable")
			return Channel{}, recoveryRequired
		}
		if critical {
			s.block("restriction_not_saved")
			return Channel{}, problem{503, "restriction_not_saved"}
		}
		return Channel{}, err
	}
	s.revision = revision
	if old, ok := s.channels[c.ID]; ok && old.Business != "none" && c.Business == "none" {
		s.businessStoppedAt[c.ID] = revision
	}
	s.channels[c.ID] = c
	return c, nil
}
