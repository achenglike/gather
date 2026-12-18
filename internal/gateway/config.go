// Package gateway implements Gather's downstream model API.
package gateway

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"unicode"
)

const (
	ProtocolChat      = "chat.completions"
	ProtocolResponses = "responses"
)

var ErrConfig = errors.New("invalid_gateway_config")

// Alias is a static, secret-free mapping from a downstream name to one
// approved channel endpoint and upstream model.
type Alias struct {
	Name            string   `json:"name"`
	ChannelID       string   `json:"channel_id"`
	EndpointVersion int64    `json:"endpoint_version"`
	Model           string   `json:"model"`
	Protocols       []string `json:"protocols"`
}

// Config is loaded once at startup. An empty Listen disables the business
// listener and is valid only when no aliases are configured.
type Config struct {
	Listen  string  `json:"listen"`
	Aliases []Alias `json:"aliases"`
}

func LoadConfig(path string) (Config, error) {
	if path == "" {
		return Config{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("%w: read", ErrConfig)
	}
	defer f.Close()
	const size = 1 << 20
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	var cfg Config
	var fields map[string]jsontext.Value
	if err != nil || len(b) > size || json.Unmarshal(b, &fields) != nil || fields == nil ||
		fields["listen"].Kind() == 'n' || fields["aliases"].Kind() == 'n' ||
		json.Unmarshal(b, &cfg, json.RejectUnknownMembers(true)) != nil {
		return Config{}, fmt.Errorf("%w: json", ErrConfig)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (cfg Config) validate() error {
	if cfg.Listen == "" {
		if len(cfg.Aliases) != 0 {
			return fmt.Errorf("%w: listener_required", ErrConfig)
		}
		return nil
	}
	ap, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || ap.Addr().Zone() != "" || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return fmt.Errorf("%w: listener", ErrConfig)
	}
	seen := make(map[string]struct{}, len(cfg.Aliases))
	for _, a := range cfg.Aliases {
		if !validAliasName(a.Name) || a.ChannelID == "" || a.EndpointVersion < 1 || strings.TrimSpace(a.Model) == "" {
			return fmt.Errorf("%w: alias", ErrConfig)
		}
		if _, ok := seen[a.Name]; ok {
			return fmt.Errorf("%w: duplicate_alias", ErrConfig)
		}
		seen[a.Name] = struct{}{}
		if len(a.Protocols) == 0 {
			return fmt.Errorf("%w: protocols", ErrConfig)
		}
		protocols := slices.Clone(a.Protocols)
		slices.Sort(protocols)
		for i, p := range protocols {
			if p != ProtocolChat && p != ProtocolResponses || i > 0 && protocols[i-1] == p {
				return fmt.Errorf("%w: protocol", ErrConfig)
			}
		}
	}
	return nil
}

func validAliasName(name string) bool {
	return len(name) <= 128 && strings.TrimSpace(name) != "" && strings.IndexFunc(name, unicode.IsControl) < 0
}

// ValidateEndpoints checks references against the locked, read-only snapshot.
func (cfg Config) ValidateEndpoints(versions map[string]int64) error {
	for _, a := range cfg.Aliases {
		if versions[a.ChannelID] != a.EndpointVersion {
			return fmt.Errorf("%w: endpoint_version", ErrConfig)
		}
	}
	return nil
}
