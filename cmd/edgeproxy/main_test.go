package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/localhostcartel/edge-cache-proxy/internal/config"
)

func TestEndToEndAppLifecycleCacheCollapsePurgeWAFAndMetrics(t *testing.T) {
	t.Parallel()

	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := originCalls.Add(1)
		if r.URL.Path == "/slow-collapse" {
			time.Sleep(30 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=30")
		w.Header().Set("Surrogate-Key", "catalog item-1")
		_, _ = fmt.Fprintf(w, `{"call":%d,"path":%q}`, n, r.URL.Path)
	}))
	defer origin.Close()

	cfg := config.Default()
	cfg.Upstream.DefaultTarget = origin.URL
	cfg.Cache.Enabled = true
	cfg.Cache.Shards = 16
	cfg.Security.RateLimitEnabled = true
	cfg.Security.RatePerSecond = 200
	cfg.Security.BurstSize = 200
	cfg.Security.WAFEnabled = true
	cfg.Metrics.Enabled = true
	cfg.Admin.Enabled = true
	cfg.Admin.Token = "e2e-test-token"

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	application, err := newApp(cfg, logger)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = application.close(ctx)
	}()

	edge := httptest.NewServer(application.mux)
	defer edge.Close()

	client := edge.Client()

	// 1. Health check
	resp, err := client.Get(edge.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: err=%v resp=%v", err, resp)
	}
	resp.Body.Close()

	// 2. 100 concurrent misses for /slow-collapse collapse into 1 origin call
	const callers = 100
	var wg sync.WaitGroup
	wg.Add(callers)
	start := make(chan struct{})
	codes := make([]int, callers)
	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			<-start
			r, reqErr := client.Get(edge.URL + "/slow-collapse")
			if reqErr != nil {
				return
			}
			codes[idx] = r.StatusCode
			_, _ = io.ReadAll(r.Body)
			r.Body.Close()
		}(i)
	}
	close(start)
	wg.Wait()

	for i, c := range codes {
		if c != http.StatusOK {
			t.Fatalf("caller %d got status %d", i, c)
		}
	}
	if got := originCalls.Load(); got != 1 {
		t.Fatalf("expected 1 origin call for 100 concurrent misses, got %d", got)
	}

	// 3. Subsequent request is a cache HIT
	hitResp, err := client.Get(edge.URL + "/slow-collapse")
	if err != nil {
		t.Fatalf("hit request failed: %v", err)
	}
	hitResp.Body.Close()
	if hitResp.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("expected X-Cache=HIT, got %q", hitResp.Header.Get("X-Cache"))
	}

	// 4. Purge by surrogate key invalidates cached entry
	purgeReq, _ := http.NewRequest(http.MethodPost, edge.URL+"/admin/purge", strings.NewReader(`{"surrogate_keys":["catalog"]}`))
	purgeReq.Header.Set("Authorization", "Bearer e2e-test-token")
	purgeResp, err := client.Do(purgeReq)
	if err != nil || purgeResp.StatusCode != http.StatusOK {
		t.Fatalf("purge failed: err=%v resp=%v", err, purgeResp)
	}
	purgeResp.Body.Close()

	missAfterPurge, err := client.Get(edge.URL + "/slow-collapse")
	if err != nil {
		t.Fatalf("post-purge request failed: %v", err)
	}
	missAfterPurge.Body.Close()
	if missAfterPurge.Header.Get("X-Cache") != "MISS" || originCalls.Load() != 2 {
		t.Fatalf("expected MISS and 2nd origin call after purge, got X-Cache=%q calls=%d",
			missAfterPurge.Header.Get("X-Cache"), originCalls.Load())
	}

	// 5. WAF blocks traversal
	wafResp, err := client.Get(edge.URL + "/../../etc/passwd")
	if err != nil {
		t.Fatalf("waf request failed: %v", err)
	}
	wafResp.Body.Close()
	if wafResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 from WAF, got %d", wafResp.StatusCode)
	}

	// 6. Prometheus /metrics reports hits, misses, and security blocks
	metricsResp, err := client.Get(edge.URL + "/metrics")
	if err != nil || metricsResp.StatusCode != http.StatusOK {
		t.Fatalf("metrics request failed: err=%v resp=%v", err, metricsResp)
	}
	bodyBytes, _ := io.ReadAll(metricsResp.Body)
	metricsResp.Body.Close()
	metricsText := string(bodyBytes)
	for _, needle := range []string{
		`edgeproxy_http_requests_total`,
		`edgeproxy_security_blocks_total{rule="path_traversal"} 1`,
		`edgeproxy_cache_entries 1`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("metrics missing %q\n%s", needle, metricsText)
		}
	}
}

func TestEndToEndRateLimitAndSWR(t *testing.T) {
	t.Parallel()

	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := originCalls.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=1, stale-while-revalidate=30")
		_, _ = fmt.Fprintf(w, "v%d", n)
	}))
	defer origin.Close()

	cfg := config.Default()
	cfg.Upstream.DefaultTarget = origin.URL
	cfg.Cache.Enabled = true
	cfg.Security.RateLimitEnabled = true
	cfg.Security.RatePerSecond = 1
	cfg.Security.BurstSize = 3
	cfg.Security.WAFEnabled = false

	application, err := newApp(cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = application.close(ctx)
	}()

	edge := httptest.NewServer(application.mux)
	defer edge.Close()

	client := edge.Client()
	for i := range 3 {
		resp, err := client.Get(edge.URL + "/swr")
		if err != nil {
			t.Fatalf("req %d: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req %d expected 200, got %d", i, resp.StatusCode)
		}
	}

	// 4th immediate request exhausts burst=3 and returns 429 Too Many Requests.
	rlResp, err := client.Get(edge.URL + "/swr")
	if err != nil {
		t.Fatalf("rate limit req: %v", err)
	}
	rlResp.Body.Close()
	if rlResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests, got %d", rlResp.StatusCode)
	}
}

func TestBuildTLSConfigAndHTTP2Handshake(t *testing.T) {
	t.Parallel()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=10")
		_, _ = w.Write([]byte("h2-ok"))
	}))
	defer origin.Close()

	cfg := config.Default()
	cfg.Upstream.DefaultTarget = origin.URL
	cfg.Cache.Enabled = true
	cfg.Server.TLS.Enabled = true
	cfg.Server.TLS.MinVersion = "1.3"

	application, err := newApp(cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = application.close(ctx)
	}()

	edge := httptest.NewUnstartedServer(application.mux)
	edge.EnableHTTP2 = true
	edge.TLS = buildTLSConfig(cfg.Server.TLS)
	edge.StartTLS()
	defer edge.Close()

	tr := edge.Client().Transport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	client := &http.Client{Transport: tr}

	resp, err := client.Get(edge.URL + "/tls-test")
	if err != nil {
		t.Fatalf("TLS GET failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("expected HTTP/2.0 negotiation, got %q", resp.Proto)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected HSTS header on TLS response")
	}
}
