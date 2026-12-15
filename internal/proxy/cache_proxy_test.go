package proxy

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
	"github.com/localhostcartel/edge-cache-proxy/internal/config"
	"github.com/localhostcartel/edge-cache-proxy/internal/metrics"
	"github.com/localhostcartel/edge-cache-proxy/internal/security"
)

func TestHandlerCacheHitMissBypassAndSWR(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		t.Fatalf("NewStaticRouter: %v", err)
	}

	store := cache.NewShardedStore(cache.ShardedConfig{
		Shards:         8,
		MaxBytes:       1 << 20,
		MaxObjectBytes: 64 << 10,
		Now:            clock,
	})

	var originCalls atomic.Int32
	refreshGate := make(chan struct{})
	var blockSecondCall atomic.Bool

	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		n := originCalls.Add(1)
		if req.URL.Path == "/nostore" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Cache-Control": []string{"no-store"}},
				Body:       io.NopCloser(strings.NewReader("uncacheable")),
			}, nil
		}
		if blockSecondCall.Load() && n == 2 {
			<-refreshGate
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":  []string{"text/plain"},
				"Cache-Control": []string{"public, max-age=10, stale-while-revalidate=20"},
				"Surrogate-Key": []string{"feed"},
			},
			Body: io.NopCloser(strings.NewReader(fmt.Sprintf("v%d", n))),
		}, nil
	})

	h, err := NewHandler(Options{
		Router:    router,
		Transport: transport,
		Cache:     store,
		Now:       clock,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. First request -> MISS
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/feed", nil))
	if rec.Header().Get("X-Cache") != "MISS" || rec.Body.String() != "v1" {
		t.Fatalf("expected MISS with v1, got X-Cache=%q body=%q", rec.Header().Get("X-Cache"), rec.Body.String())
	}

	// 2. Second request within max-age -> HIT with Age header
	advance(4 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/feed", nil))
	if rec.Header().Get("X-Cache") != "HIT" || rec.Body.String() != "v1" || rec.Header().Get("Age") != "4" {
		t.Fatalf("expected HIT v1 Age=4, got X-Cache=%q body=%q Age=%q", rec.Header().Get("X-Cache"), rec.Body.String(), rec.Header().Get("Age"))
	}
	if originCalls.Load() != 1 {
		t.Fatalf("expected 1 origin call after HIT, got %d", originCalls.Load())
	}

	// 3. Advance into SWR window -> immediate STALE response + async background refresh
	blockSecondCall.Store(true)
	advance(8 * time.Second) // t=12s (fresh=10s, swr=30s)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/feed", nil))
	if rec.Header().Get("X-Cache") != "STALE" || rec.Body.String() != "v1" {
		t.Fatalf("expected immediate STALE with v1, got X-Cache=%q body=%q", rec.Header().Get("X-Cache"), rec.Body.String())
	}

	// Unblock background refresh and wait for it to populate v2.
	close(refreshGate)
	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.WaitBackground(waitCtx); err != nil {
		t.Fatalf("WaitBackground: %v", err)
	}

	// 4. Subsequent request -> fresh HIT with v2
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/feed", nil))
	if rec.Header().Get("X-Cache") != "HIT" || rec.Body.String() != "v2" {
		t.Fatalf("expected HIT with v2 after SWR refresh, got X-Cache=%q body=%q", rec.Header().Get("X-Cache"), rec.Body.String())
	}

	// 5. Origin Cache-Control: no-store -> BYPASS
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/nostore", nil))
	if rec.Header().Get("X-Cache") != "BYPASS" {
		t.Fatalf("expected BYPASS for no-store origin response, got %q", rec.Header().Get("X-Cache"))
	}
}

func TestHandlerSingleflightCollapsesConcurrentMisses(t *testing.T) {
	t.Parallel()

	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		t.Fatalf("NewStaticRouter: %v", err)
	}

	store := cache.NewShardedStore(cache.ShardedConfig{
		Shards:         8,
		MaxBytes:       1 << 20,
		MaxObjectBytes: 64 << 10,
	})

	var originCalls atomic.Int32
	originStarted := make(chan struct{})
	releaseOrigin := make(chan struct{})

	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		if originCalls.Add(1) == 1 {
			close(originStarted)
		}
		<-releaseOrigin
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Cache-Control": []string{"public, max-age=30"}},
			Body:       io.NopCloser(strings.NewReader("coalesced-payload")),
		}, nil
	})

	h, err := NewHandler(Options{
		Router:    router,
		Transport: transport,
		Cache:     store,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	const concurrency = 100
	var ready sync.WaitGroup
	var done sync.WaitGroup
	ready.Add(concurrency)
	done.Add(concurrency)

	startGate := make(chan struct{})
	statuses := make([]int, concurrency)
	bodies := make([]string, concurrency)

	for i := range concurrency {
		go func(idx int) {
			defer done.Done()
			ready.Done()
			<-startGate
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://edge.local/hot-item", nil))
			statuses[idx] = rec.Code
			bodies[idx] = rec.Body.String()
		}(i)
	}

	ready.Wait()
	close(startGate)
	<-originStarted
	// Give remaining goroutines a brief moment to enter singleflight before releasing origin.
	time.Sleep(15 * time.Millisecond)
	close(releaseOrigin)
	done.Wait()

	if got := originCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 coalesced origin call across %d concurrent misses, got %d", concurrency, got)
	}
	for i := range concurrency {
		if statuses[i] != http.StatusOK || bodies[i] != "coalesced-payload" {
			t.Fatalf("caller %d got status=%d body=%q", i, statuses[i], bodies[i])
		}
	}
}

func TestHandlerSecurityHeadersAndMetricsRecording(t *testing.T) {
	t.Parallel()

	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		t.Fatalf("NewStaticRouter: %v", err)
	}

	waf, err := security.NewWAF(security.WAFConfig{
		MaxHeaderBytes:     4096,
		BlockPathTraversal: true,
		BlockSQLi:          true,
	})
	if err != nil {
		t.Fatalf("NewWAF: %v", err)
	}
	limiter := security.NewTokenBucketLimiter(security.RateLimiterConfig{
		RatePerSecond: 10,
		BurstSize:     2,
	})
	defer limiter.Stop()

	rec := metrics.NewPrometheusRecorder()
	h, err := NewHandler(Options{
		Router:          router,
		Security:        security.NewChain(limiter, waf),
		SecurityHeaders: true,
		TLSEnabled:      true,
		Metrics:         rec,
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Normal request gets security headers + HSTS.
	req := httptest.NewRequest(http.MethodGet, "https://edge.local/hello", nil)
	req.RemoteAddr = "198.51.100.77:5000"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" || rr.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("missing security headers on response: %+v", rr.Header())
	}

	// SQLi request is blocked with 403 and recorded in metrics.
	badReq := httptest.NewRequest(http.MethodGet, "https://edge.local/items?q=1%20UNION%20SELECT%201", nil)
	badReq.RemoteAddr = "198.51.100.77:5001"
	badRR := httptest.NewRecorder()
	h.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi, got %d", badRR.Code)
	}

	// Third request from same IP exceeds burst=2 -> 429.
	rlReq := httptest.NewRequest(http.MethodGet, "https://edge.local/hello", nil)
	rlReq.RemoteAddr = "198.51.100.77:5002"
	rlRR := httptest.NewRecorder()
	h.ServeHTTP(rlRR, rlReq)
	if rlRR.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst exhausted, got %d", rlRR.Code)
	}

	var metricsBuf strings.Builder
	rec.WritePrometheus(&metricsBuf)
	out := metricsBuf.String()
	if !strings.Contains(out, `edgeproxy_security_blocks_total{rule="sqli"} 1`) {
		t.Fatalf("expected sqli metric in output:\n%s", out)
	}
	if !strings.Contains(out, `edgeproxy_security_blocks_total{rule="rate_limit"} 1`) {
		t.Fatalf("expected rate_limit metric in output:\n%s", out)
	}
}
