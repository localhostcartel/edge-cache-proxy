package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
	"github.com/localhostcartel/edge-cache-proxy/internal/config"
	"github.com/localhostcartel/edge-cache-proxy/internal/metrics"
	"github.com/localhostcartel/edge-cache-proxy/internal/proxy"
	"github.com/localhostcartel/edge-cache-proxy/internal/security"
)

type app struct {
	handler   *proxy.Handler
	mux       http.Handler
	transport *http.Transport
	limiter   *security.TokenBucketLimiter
}

func (a *app) close(ctx context.Context) error {
	if a.limiter != nil {
		a.limiter.Stop()
	}
	if a.transport != nil {
		a.transport.CloseIdleConnections()
	}
	if a.handler != nil {
		return a.handler.WaitBackground(ctx)
	}
	return nil
}

func newApp(cfg config.Config, logger *slog.Logger) (*app, error) {
	router, err := proxy.NewStaticRouter(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("build upstream router: %w", err)
	}

	transport := proxy.NewTransport(cfg.Upstream)

	var (
		store        cache.Store
		shardedStore *cache.ShardedStore
	)
	if cfg.Cache.Enabled {
		shardedStore = cache.NewShardedStore(cache.ShardedConfig{
			Shards:         cfg.Cache.Shards,
			MaxBytes:       cfg.Cache.MaxBytes,
			MaxObjectBytes: cfg.Cache.MaxObjectBytes,
		})
		store = shardedStore
	}

	var (
		inspectors []security.Inspector
		limiter    *security.TokenBucketLimiter
	)
	if cfg.Security.RateLimitEnabled {
		limiter = security.NewTokenBucketLimiter(security.RateLimiterConfig{
			RatePerSecond:     cfg.Security.RatePerSecond,
			BurstSize:         cfg.Security.BurstSize,
			CleanupInterval:   cfg.Security.RateLimitCleanupInterval,
			EntryTTL:          cfg.Security.RateLimitEntryTTL,
			TrustForwardedFor: cfg.Security.TrustForwardedFor,
		})
		inspectors = append(inspectors, limiter)
	}
	if cfg.Security.WAFEnabled {
		waf, err := security.NewWAF(security.WAFConfig{
			MaxHeaderBytes:     cfg.Security.MaxHeaderBytes,
			BlockPathTraversal: true,
			BlockSQLi:          true,
			ExtraPatterns:      cfg.Security.ExtraWAFPatterns,
		})
		if err != nil {
			if limiter != nil {
				limiter.Stop()
			}
			return nil, fmt.Errorf("initialize WAF: %w", err)
		}
		inspectors = append(inspectors, waf)
	}

	var (
		rec     metrics.Recorder = metrics.Noop{}
		promRec *metrics.PrometheusRecorder
	)
	if cfg.Metrics.Enabled {
		promRec = metrics.NewPrometheusRecorder()
		if shardedStore != nil {
			promRec.RegisterCacheStats(func() (int, int64) {
				return shardedStore.Len(), shardedStore.Bytes()
			})
		}
		rec = promRec
	}

	handler, err := proxy.NewHandler(proxy.Options{
		Router:              router,
		Transport:           transport,
		Cache:               store,
		CacheDefaultTTL:     cfg.Cache.DefaultTTL,
		CacheMaxObjectBytes: cfg.Cache.MaxObjectBytes,
		Security:            security.NewChain(inspectors...),
		SecurityHeaders:     cfg.Security.SecurityHeadersEnabled,
		TLSEnabled:          cfg.Server.TLS.Enabled,
		Metrics:             rec,
		Logger:              logger,
		RequestTimeout:      cfg.Upstream.RequestTimeout,
	})
	if err != nil {
		if limiter != nil {
			limiter.Stop()
		}
		return nil, fmt.Errorf("initialize proxy handler: %w", err)
	}

	var adminHandler http.Handler
	if cfg.Admin.Enabled {
		adminHandler = proxy.NewAdminHandler(store, cfg.Admin.Token, logger)
	}

	// Dispatch internal control paths without http.ServeMux path-cleaning
	// redirects so raw traversal payloads reach the edge WAF untouched.
	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case promRec != nil && r.URL.Path == cfg.Metrics.Path && r.Method == http.MethodGet:
			promRec.Handler().ServeHTTP(w, r)
		case adminHandler != nil && r.URL.Path == "/admin/purge":
			adminHandler.ServeHTTP(w, r)
		default:
			handler.ServeHTTP(w, r)
		}
	})

	return &app{
		handler:   handler,
		mux:       rootHandler,
		transport: transport,
		limiter:   limiter,
	}, nil
}

func main() {
	configPath := flag.String("config", "", "path to YAML configuration file (optional; env vars override)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("failed to load configuration", slog.String("error", err.Error()))
		os.Exit(1)
	}

	logger := newLogger(cfg.Logging.Level)

	application, err := newApp(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize edgeproxy", slog.String("error", err.Error()))
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:           cfg.Server.ListenAddr,
		Handler:        application.mux,
		ReadTimeout:    cfg.Server.ReadTimeout,
		WriteTimeout:   cfg.Server.WriteTimeout,
		IdleTimeout:    cfg.Server.IdleTimeout,
		MaxHeaderBytes: cfg.Server.MaxHeaderBytes,
	}
	if cfg.Server.TLS.Enabled {
		srv.TLSConfig = buildTLSConfig(cfg.Server.TLS)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("edgeproxy listening",
			slog.String("addr", cfg.Server.ListenAddr),
			slog.String("default_upstream", cfg.Upstream.DefaultTarget),
			slog.Bool("tls_enabled", cfg.Server.TLS.Enabled),
			slog.Bool("cache_enabled", cfg.Cache.Enabled),
			slog.Bool("rate_limit_enabled", cfg.Security.RateLimitEnabled),
			slog.Bool("waf_enabled", cfg.Security.WAFEnabled),
			slog.Bool("metrics_enabled", cfg.Metrics.Enabled),
			slog.Bool("admin_enabled", cfg.Admin.Enabled),
		)
		var serveErr error
		if cfg.Server.TLS.Enabled {
			serveErr = srv.ListenAndServeTLS(cfg.Server.TLS.CertFile, cfg.Server.TLS.KeyFile)
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			logger.Error("server error", slog.String("error", serveErr.Error()))
			_ = application.close(context.Background())
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", slog.String("error", err.Error()))
			_ = application.close(shutdownCtx)
			os.Exit(1)
		}
		if err := application.close(shutdownCtx); err != nil {
			logger.Warn("background refresh drain timed out", slog.String("error", err.Error()))
		}
		logger.Info("edgeproxy stopped cleanly")
	}
}

func buildTLSConfig(cfg config.TLSConfig) *tls.Config {
	var minVer uint16 = tls.VersionTLS12
	if cfg.MinVersion == "1.3" {
		minVer = tls.VersionTLS13
	}
	return &tls.Config{
		MinVersion: minVer,
		NextProtos: []string{"h2", "http/1.1"},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}
