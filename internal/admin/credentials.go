package admin

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"time"
)

type candidate struct {
	Key     string `json:"key"`
	Confirm int64  `json:"endpoint_version"`
}

func (s *Service) credentialRequest(r *http.Request, parts []string) (any, error) {
	version, err := match(r)
	if err != nil {
		return nil, err
	}
	id := parts[0]
	if len(parts) == 2 {
		var in candidate
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.addCredential(r.Context(), id, version, in)
	}
	if len(parts) != 4 {
		return nil, missing
	}
	key, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || key <= 0 {
		return nil, missing
	}
	switch parts[3] {
	case "verify":
		return s.verify(r.Context(), id, version, key)
	case "revoke", "activate":
		return s.transition(r.Context(), id, version, key, parts[3])
	}
	return nil, missing
}

func (s *Service) addCredential(ctx context.Context, id string, version int64, in candidate) (Channel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.edit(id, version)
	if err != nil {
		return Channel{}, err
	}
	if !s.Ready() {
		return Channel{}, recoveryRequired
	}
	if in.Confirm != c.EndpointVersion {
		return Channel{}, problem{409, "confirm_endpoint"}
	}
	if !s.validSecret(in.Key) {
		return Channel{}, problem{400, "invalid_key"}
	}
	var n int64 = 1
	if len(c.Credentials) > 0 {
		n = c.Credentials[len(c.Credentials)-1].Version + 1
	}
	wrapped, body, err := s.seal(c, n, []byte(in.Key))
	if err != nil {
		return Channel{}, problem{503, "master_key_required"}
	}
	c.Credentials = append(c.Credentials, Credential{Version: n, State: "candidate", EndpointVersion: c.EndpointVersion})
	return s.commit(ctx, c, "candidate", n, false, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO credentials(channel,version,endpoint_version,state,algorithm,wrapped_key,ciphertext) VALUES(?,?,?,'candidate',?,?,?)", id, n, c.EndpointVersion, algorithm, wrapped, body)
		return err
	})
}

func (c Channel) credential(n int64) (*Credential, error) {
	for i := range c.Credentials {
		k := &c.Credentials[i]
		if k.Version == n && k.EndpointVersion == c.EndpointVersion && k.State != "revoked" {
			return k, nil
		}
	}
	return nil, missing
}

const evidenceTTL = 5 * time.Minute

func (s *Service) transition(ctx context.Context, id string, version, key int64, action string) (Channel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.edit(id, version)
	if err != nil {
		return Channel{}, err
	}
	k, err := c.credential(key)
	if err != nil {
		return Channel{}, err
	}
	original := *k
	revoke := action == "revoke"
	if revoke {
		if k.State == "active" {
			c.Business = "none"
		}
		k.State = "revoked"
	} else {
		if !s.Ready() {
			return Channel{}, recoveryRequired
		}
		age := s.now().Sub(time.UnixMilli(k.CheckedAt))
		if !c.Enabled || !c.Probe || k.State != "candidate" || k.CheckedVersion != version || k.Result != "ok" || age < 0 || age >= evidenceTTL {
			return Channel{}, problem{409, "verification_required"}
		}
		for i := range c.Credentials {
			if c.Credentials[i].State == "active" {
				c.Credentials[i].State = "revoked"
			}
		}
		k.State = "active"
		c.Business = "none"
	}
	return s.commit(ctx, c, action, key, revoke, func(tx *sql.Tx) error {
		if !revoke {
			// Authenticate the saved candidate in the same transaction that
			// retires the active key. Disk damage must not cause a partial swap.
			plain, err := s.unseal(tx, c, original)
			if err != nil {
				return err
			}
			clear(plain)
			if _, err := tx.Exec("UPDATE credentials SET state='revoked',wrapped_key=NULL WHERE channel=? AND state='active'", id); err != nil {
				return err
			}
		}
		res, err := tx.Exec("UPDATE credentials SET state=?,wrapped_key=CASE WHEN ? THEN NULL ELSE wrapped_key END WHERE channel=? AND version=? AND state!='revoked'", k.State, revoke, id, key)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return conflict
		}
		return nil
	})
}
