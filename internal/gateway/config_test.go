package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateConfig(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8318", Aliases: []Alias{{Name: "daily-chat", ChannelID: "a", EndpointVersion: 1, Model: "upstream-model", Protocols: []string{ProtocolChat}}}}
	validate := func(cfg Config) error {
		if err := cfg.validate(); err != nil {
			return err
		}
		return cfg.ValidateEndpoints(map[string]int64{"a": 1})
	}
	if err := validate(base); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"duplicate":       func(c *Config) { c.Aliases = append(c.Aliases, c.Aliases[0]) },
		"unknown channel": func(c *Config) { c.Aliases[0].ChannelID = "missing" },
		"old endpoint":    func(c *Config) { c.Aliases[0].EndpointVersion = 2 },
		"empty model":     func(c *Config) { c.Aliases[0].Model = " " },
		"no protocol":     func(c *Config) { c.Aliases[0].Protocols = nil },
		"public listener": func(c *Config) { c.Listen = "0.0.0.0:8318" },
	} {
		t.Run(name, func(t *testing.T) {
			got := base
			got.Aliases = append([]Alias(nil), base.Aliases...)
			mutate(&got)
			if err := validate(got); err == nil || !strings.Contains(err.Error(), ErrConfig.Error()) {
				t.Fatalf("ValidateConfig = %v", err)
			}
		})
	}
}

func TestLoadConfigStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8318","aliases":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8318","aliases":[],"extra":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestConfigRejectAmbiguity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	for _, body := range []string{"null", `{"listen":"127.0.0.1:1234","listen":""}`, `{"LISTEN":"127.0.0.1:1234"}`, `{"listen":null}`, "{} garbage"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}
