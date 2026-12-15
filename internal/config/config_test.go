package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadFromYAMLAndEnvOverride(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "edgeproxy.yaml")
	yamlContent := `
server:
  listen_addr: ":9090"
  read_timeout: 5s
upstream:
  default_target: "http://origin-a.internal:8081"
  routes:
    - name: api
      path_prefix: "/api"
      target: "http://api-origin.internal:8082"
      strip_prefix: true
logging:
  level: warn
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	env := map[string]string{
		"EDGE_LISTEN_ADDR":  ":8443",
		"EDGE_UPSTREAM_URL": "https://origin-override.internal:8443",
		"EDGE_LOG_LEVEL":    "DEBUG",
	}
	cfg, err := LoadWithEnv(cfgPath, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithEnv unexpected error: %v", err)
	}

	if cfg.Server.ListenAddr != ":8443" {
		t.Fatalf("expected env override listen_addr :8443, got %q", cfg.Server.ListenAddr)
	}
	if cfg.Server.ReadTimeout != 5*time.Second {
		t.Fatalf("expected yaml read_timeout 5s, got %v", cfg.Server.ReadTimeout)
	}
	if cfg.Upstream.DefaultTarget != "https://origin-override.internal:8443" {
		t.Fatalf("expected env override upstream target, got %q", cfg.Upstream.DefaultTarget)
	}
	if len(cfg.Upstream.Routes) != 1 || !cfg.Upstream.Routes[0].StripPrefix {
		t.Fatalf("expected 1 route with strip_prefix=true, got %+v", cfg.Upstream.Routes)
	}
	if cfg.Logging.Level != "debug" {
		t.Fatalf("expected lowercased log level debug, got %q", cfg.Logging.Level)
	}
}

func TestLoadEnvOnlyWithoutFile(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"EDGE_UPSTREAM_URL":     "http://127.0.0.1:9001",
		"EDGE_UPSTREAM_TIMEOUT": "25s",
		"EDGE_CACHE_ENABLED":    "true",
		"EDGE_CACHE_SHARDS":     "32",
		"EDGE_ADMIN_ENABLED":    "true",
		"EDGE_ADMIN_TOKEN":      "test-admin-token",
	}
	cfg, err := LoadWithEnv("", func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadWithEnv unexpected error: %v", err)
	}
	if cfg.Upstream.RequestTimeout != 25*time.Second {
		t.Fatalf("expected request timeout 25s, got %v", cfg.Upstream.RequestTimeout)
	}
	if !cfg.Cache.Enabled || cfg.Cache.Shards != 32 {
		t.Fatalf("expected cache enabled with 32 shards, got %+v", cfg.Cache)
	}
	if !cfg.Admin.Enabled || cfg.Admin.Token != "test-admin-token" {
		t.Fatalf("expected admin enabled with token, got %+v", cfg.Admin)
	}
}

func TestValidateErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "missing upstream",
			mutate: func(c *Config) {
				c.Upstream.DefaultTarget = ""
				c.Upstream.Routes = nil
			},
		},
		{
			name: "invalid scheme",
			mutate: func(c *Config) {
				c.Upstream.DefaultTarget = "ftp://example.com"
			},
		},
		{
			name: "invalid route prefix",
			mutate: func(c *Config) {
				c.Upstream.Routes = []RouteConfig{{PathPrefix: "api", Target: "http://127.0.0.1:9001"}}
			},
		},
		{
			name: "admin enabled without token",
			mutate: func(c *Config) {
				c.Admin.Enabled = true
				c.Admin.Token = ""
			},
		},
		{
			name: "invalid log level",
			mutate: func(c *Config) {
				c.Logging.Level = "verbose"
			},
		},
		{
			name: "tls enabled without cert or key",
			mutate: func(c *Config) {
				c.Server.TLS.Enabled = true
				c.Server.TLS.CertFile = ""
			},
		},
		{
			name: "tls invalid min version",
			mutate: func(c *Config) {
				c.Server.TLS.Enabled = true
				c.Server.TLS.CertFile = "cert.pem"
				c.Server.TLS.KeyFile = "key.pem"
				c.Server.TLS.MinVersion = "1.1"
			},
		},
		{
			name: "rate limit enabled with zero burst",
			mutate: func(c *Config) {
				c.Security.RateLimitEnabled = true
				c.Security.BurstSize = 0
			},
		},
		{
			name: "metrics invalid path",
			mutate: func(c *Config) {
				c.Metrics.Enabled = true
				c.Metrics.Path = "metrics"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			cfg.Upstream.DefaultTarget = "http://127.0.0.1:9001"
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
