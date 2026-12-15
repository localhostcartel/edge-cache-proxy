package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config defines the runtime configuration for the edge reverse proxy.
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Upstream UpstreamConfig `yaml:"upstream"`
	Cache    CacheConfig    `yaml:"cache"`
	Security SecurityConfig `yaml:"security"`
	Admin    AdminConfig    `yaml:"admin"`
	Metrics  MetricsConfig  `yaml:"metrics"`
	Logging  LoggingConfig  `yaml:"logging"`
}

// ServerConfig controls HTTP/TLS listener and shutdown behavior.
type ServerConfig struct {
	ListenAddr      string        `yaml:"listen_addr"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes  int           `yaml:"max_header_bytes"`
	TLS             TLSConfig     `yaml:"tls"`
}

// TLSConfig configures TLS 1.2/1.3 + HTTP/2 termination.
type TLSConfig struct {
	Enabled    bool   `yaml:"enabled"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	MinVersion string `yaml:"min_version"`
}

// UpstreamConfig defines origin targets, routing rules, and connection pooling.
type UpstreamConfig struct {
	DefaultTarget       string        `yaml:"default_target"`
	Routes              []RouteConfig `yaml:"routes"`
	RequestTimeout      time.Duration `yaml:"request_timeout"`
	DialTimeout         time.Duration `yaml:"dial_timeout"`
	TLSHandshakeTimeout time.Duration `yaml:"tls_handshake_timeout"`
	MaxIdleConns        int           `yaml:"max_idle_conns"`
	MaxIdleConnsPerHost int           `yaml:"max_idle_conns_per_host"`
	IdleConnTimeout     time.Duration `yaml:"idle_conn_timeout"`
}

// RouteConfig maps a host and/or path prefix to a specific upstream URL.
type RouteConfig struct {
	Name        string `yaml:"name"`
	Host        string `yaml:"host"`
	PathPrefix  string `yaml:"path_prefix"`
	Target      string `yaml:"target"`
	StripPrefix bool   `yaml:"strip_prefix"`
}

// CacheConfig holds cache sizing and TTL policies (wired in Phase 2).
type CacheConfig struct {
	Enabled         bool          `yaml:"enabled"`
	Shards          int           `yaml:"shards"`
	MaxBytes        int64         `yaml:"max_bytes"`
	DefaultTTL      time.Duration `yaml:"default_ttl"`
	MaxObjectBytes  int64         `yaml:"max_object_bytes"`
}

// SecurityConfig holds edge rate limiting, security headers, and WAF settings.
type SecurityConfig struct {
	RateLimitEnabled         bool          `yaml:"rate_limit_enabled"`
	RatePerSecond            float64       `yaml:"rate_per_second"`
	BurstSize                int           `yaml:"burst_size"`
	RateLimitCleanupInterval time.Duration `yaml:"rate_limit_cleanup_interval"`
	RateLimitEntryTTL        time.Duration `yaml:"rate_limit_entry_ttl"`
	TrustForwardedFor        bool          `yaml:"trust_forwarded_for"`
	WAFEnabled               bool          `yaml:"waf_enabled"`
	MaxHeaderBytes           int           `yaml:"max_header_bytes"`
	ExtraWAFPatterns         []string      `yaml:"extra_waf_patterns"`
	SecurityHeadersEnabled   bool          `yaml:"security_headers_enabled"`
}

// AdminConfig holds internal admin API settings (wired in Phase 2).
type AdminConfig struct {
	Enabled bool   `yaml:"enabled"`
	Token   string `yaml:"token"`
}

// MetricsConfig controls Prometheus instrumentation (wired in Phase 3).
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
}

// LoggingConfig controls structured slog output.
type LoggingConfig struct {
	Level string `yaml:"level"`
}

// Default returns a Config populated with safe, production-oriented defaults.
// No secrets are populated by default.
func Default() Config {
	return Config{
		Server: ServerConfig{
			ListenAddr:      ":8080",
			ReadTimeout:     10 * time.Second,
			WriteTimeout:    30 * time.Second,
			IdleTimeout:     120 * time.Second,
			ShutdownTimeout: 15 * time.Second,
			MaxHeaderBytes:  64 << 10, // 64 KiB
			TLS: TLSConfig{
				Enabled:    false,
				MinVersion: "1.2",
			},
		},
		Upstream: UpstreamConfig{
			RequestTimeout:      15 * time.Second,
			DialTimeout:         5 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     90 * time.Second,
		},
		Cache: CacheConfig{
			Enabled:        false,
			Shards:         64,
			MaxBytes:       128 << 20, // 128 MiB
			DefaultTTL:     60 * time.Second,
			MaxObjectBytes: 4 << 20, // 4 MiB
		},
		Security: SecurityConfig{
			RateLimitEnabled:         false,
			RatePerSecond:            50,
			BurstSize:                100,
			RateLimitCleanupInterval: 1 * time.Minute,
			RateLimitEntryTTL:        5 * time.Minute,
			TrustForwardedFor:        false,
			WAFEnabled:               false,
			MaxHeaderBytes:           16 << 10, // 16 KiB
			SecurityHeadersEnabled:   true,
		},
		Admin: AdminConfig{
			Enabled: false,
		},
		Metrics: MetricsConfig{
			Enabled: false,
			Path:    "/metrics",
		},
		Logging: LoggingConfig{
			Level: "info",
		},
	}
}

// Load reads an optional YAML configuration file, applies environment overrides,
// and validates the resulting Config.
func Load(path string) (Config, error) {
	return LoadWithEnv(path, os.Getenv)
}

// LoadWithEnv reads an optional YAML configuration file and applies environment
// overrides via the provided lookup function, making environment tests deterministic.
func LoadWithEnv(path string, getenv func(string) string) (Config, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse yaml %q: %w", path, err)
		}
	}

	if err := applyEnv(&cfg, getenv); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func applyEnv(cfg *Config, getenv func(string) string) error {
	if v := strings.TrimSpace(getenv("EDGE_LISTEN_ADDR")); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := strings.TrimSpace(getenv("EDGE_UPSTREAM_URL")); v != "" {
		cfg.Upstream.DefaultTarget = v
	}
	if v := strings.TrimSpace(getenv("EDGE_LOG_LEVEL")); v != "" {
		cfg.Logging.Level = strings.ToLower(v)
	}
	if v := strings.TrimSpace(getenv("EDGE_ADMIN_TOKEN")); v != "" {
		cfg.Admin.Token = v
	}
	if v := strings.TrimSpace(getenv("EDGE_TLS_CERT_FILE")); v != "" {
		cfg.Server.TLS.CertFile = v
	}
	if v := strings.TrimSpace(getenv("EDGE_TLS_KEY_FILE")); v != "" {
		cfg.Server.TLS.KeyFile = v
	}
	if v := strings.TrimSpace(getenv("EDGE_TLS_MIN_VERSION")); v != "" {
		cfg.Server.TLS.MinVersion = v
	}
	if v := strings.TrimSpace(getenv("EDGE_METRICS_PATH")); v != "" {
		cfg.Metrics.Path = v
	}

	var err error
	if cfg.Server.TLS.Enabled, err = parseBoolEnv(getenv, "EDGE_TLS_ENABLED", cfg.Server.TLS.Enabled); err != nil {
		return err
	}
	if cfg.Security.RateLimitEnabled, err = parseBoolEnv(getenv, "EDGE_RATE_LIMIT_ENABLED", cfg.Security.RateLimitEnabled); err != nil {
		return err
	}
	if cfg.Security.RatePerSecond, err = parseFloat64Env(getenv, "EDGE_RATE_PER_SECOND", cfg.Security.RatePerSecond); err != nil {
		return err
	}
	if cfg.Security.BurstSize, err = parseIntEnv(getenv, "EDGE_RATE_BURST", cfg.Security.BurstSize); err != nil {
		return err
	}
	if cfg.Security.WAFEnabled, err = parseBoolEnv(getenv, "EDGE_WAF_ENABLED", cfg.Security.WAFEnabled); err != nil {
		return err
	}
	if cfg.Security.SecurityHeadersEnabled, err = parseBoolEnv(getenv, "EDGE_SECURITY_HEADERS_ENABLED", cfg.Security.SecurityHeadersEnabled); err != nil {
		return err
	}
	if cfg.Metrics.Enabled, err = parseBoolEnv(getenv, "EDGE_METRICS_ENABLED", cfg.Metrics.Enabled); err != nil {
		return err
	}
	if cfg.Cache.Enabled, err = parseBoolEnv(getenv, "EDGE_CACHE_ENABLED", cfg.Cache.Enabled); err != nil {
		return err
	}
	if cfg.Cache.Shards, err = parseIntEnv(getenv, "EDGE_CACHE_SHARDS", cfg.Cache.Shards); err != nil {
		return err
	}
	if cfg.Cache.MaxBytes, err = parseInt64Env(getenv, "EDGE_CACHE_MAX_BYTES", cfg.Cache.MaxBytes); err != nil {
		return err
	}
	if cfg.Cache.DefaultTTL, err = parseDurationEnv(getenv, "EDGE_CACHE_DEFAULT_TTL", cfg.Cache.DefaultTTL); err != nil {
		return err
	}
	if cfg.Cache.MaxObjectBytes, err = parseInt64Env(getenv, "EDGE_CACHE_MAX_OBJECT_BYTES", cfg.Cache.MaxObjectBytes); err != nil {
		return err
	}
	if cfg.Admin.Enabled, err = parseBoolEnv(getenv, "EDGE_ADMIN_ENABLED", cfg.Admin.Enabled); err != nil {
		return err
	}
	if cfg.Server.ReadTimeout, err = parseDurationEnv(getenv, "EDGE_READ_TIMEOUT", cfg.Server.ReadTimeout); err != nil {
		return err
	}
	if cfg.Server.WriteTimeout, err = parseDurationEnv(getenv, "EDGE_WRITE_TIMEOUT", cfg.Server.WriteTimeout); err != nil {
		return err
	}
	if cfg.Server.IdleTimeout, err = parseDurationEnv(getenv, "EDGE_IDLE_TIMEOUT", cfg.Server.IdleTimeout); err != nil {
		return err
	}
	if cfg.Server.ShutdownTimeout, err = parseDurationEnv(getenv, "EDGE_SHUTDOWN_TIMEOUT", cfg.Server.ShutdownTimeout); err != nil {
		return err
	}
	if cfg.Upstream.RequestTimeout, err = parseDurationEnv(getenv, "EDGE_UPSTREAM_TIMEOUT", cfg.Upstream.RequestTimeout); err != nil {
		return err
	}

	return nil
}

func parseDurationEnv(getenv func(string) string, key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s duration %q: %w", key, raw, err)
	}
	return d, nil
}

func parseBoolEnv(getenv func(string) string, key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s boolean %q: %w", key, raw, err)
	}
	return v, nil
}

func parseIntEnv(getenv func(string) string, key string, fallback int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s integer %q: %w", key, raw, err)
	}
	return v, nil
}

func parseInt64Env(getenv func(string) string, key string, fallback int64) (int64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s int64 %q: %w", key, raw, err)
	}
	return v, nil
}

func parseFloat64Env(getenv func(string) string, key string, fallback float64) (float64, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s float64 %q: %w", key, raw, err)
	}
	return v, nil
}

// Validate verifies required fields, timeouts, URLs, and security invariants.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Server.ListenAddr) == "" {
		return errors.New("server.listen_addr must not be empty")
	}
	if c.Server.ReadTimeout <= 0 || c.Server.WriteTimeout <= 0 || c.Server.IdleTimeout <= 0 || c.Server.ShutdownTimeout <= 0 {
		return errors.New("server timeouts must all be positive")
	}
	if c.Upstream.RequestTimeout <= 0 || c.Upstream.DialTimeout <= 0 || c.Upstream.TLSHandshakeTimeout <= 0 {
		return errors.New("upstream timeouts must all be positive")
	}
	if c.Upstream.MaxIdleConns < 0 || c.Upstream.MaxIdleConnsPerHost < 0 {
		return errors.New("upstream connection pool sizes must be non-negative")
	}

	if strings.TrimSpace(c.Upstream.DefaultTarget) == "" && len(c.Upstream.Routes) == 0 {
		return errors.New("at least one upstream (upstream.default_target or upstream.routes) is required")
	}

	if strings.TrimSpace(c.Upstream.DefaultTarget) != "" {
		if err := validateUpstreamURL(c.Upstream.DefaultTarget); err != nil {
			return fmt.Errorf("upstream.default_target: %w", err)
		}
	}

	for i, route := range c.Upstream.Routes {
		if strings.TrimSpace(route.Target) == "" {
			return fmt.Errorf("upstream.routes[%d].target must not be empty", i)
		}
		if err := validateUpstreamURL(route.Target); err != nil {
			return fmt.Errorf("upstream.routes[%d].target: %w", i, err)
		}
		if route.PathPrefix != "" && !strings.HasPrefix(route.PathPrefix, "/") {
			return fmt.Errorf("upstream.routes[%d].path_prefix must start with '/'", i)
		}
	}

	switch strings.ToLower(c.Logging.Level) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level %q must be one of debug, info, warn, error", c.Logging.Level)
	}

	if c.Cache.Enabled {
		if c.Cache.Shards <= 0 {
			return errors.New("cache.shards must be positive when cache.enabled is true")
		}
		if c.Cache.MaxBytes <= 0 {
			return errors.New("cache.max_bytes must be positive when cache.enabled is true")
		}
		if c.Cache.MaxObjectBytes <= 0 {
			return errors.New("cache.max_object_bytes must be positive when cache.enabled is true")
		}
		if c.Cache.DefaultTTL < 0 {
			return errors.New("cache.default_ttl must be non-negative")
		}
	}

	if c.Server.TLS.Enabled {
		if strings.TrimSpace(c.Server.TLS.CertFile) == "" || strings.TrimSpace(c.Server.TLS.KeyFile) == "" {
			return errors.New("server.tls.cert_file and server.tls.key_file are required when server.tls.enabled is true")
		}
		switch c.Server.TLS.MinVersion {
		case "", "1.2", "1.3":
		default:
			return fmt.Errorf("server.tls.min_version %q must be 1.2 or 1.3", c.Server.TLS.MinVersion)
		}
	}

	if c.Security.RateLimitEnabled {
		if c.Security.RatePerSecond <= 0 {
			return errors.New("security.rate_per_second must be positive when rate limiting is enabled")
		}
		if c.Security.BurstSize <= 0 {
			return errors.New("security.burst_size must be positive when rate limiting is enabled")
		}
		if c.Security.RateLimitCleanupInterval <= 0 || c.Security.RateLimitEntryTTL <= 0 {
			return errors.New("security rate limit cleanup_interval and entry_ttl must be positive")
		}
	}

	if c.Security.WAFEnabled && c.Security.MaxHeaderBytes <= 0 {
		return errors.New("security.max_header_bytes must be positive when WAF is enabled")
	}

	if c.Metrics.Enabled && !strings.HasPrefix(c.Metrics.Path, "/") {
		return errors.New("metrics.path must start with '/'")
	}

	if c.Admin.Enabled && strings.TrimSpace(c.Admin.Token) == "" {
		return errors.New("admin.token is required when admin.enabled is true")
	}

	return nil
}

func validateUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (expected http or https)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("url %q must include host", raw)
	}
	return nil
}
