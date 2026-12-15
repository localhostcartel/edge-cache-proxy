package security

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTokenBucketLimiterBurstRefillAndEviction(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	limiter := NewTokenBucketLimiter(RateLimiterConfig{
		RatePerSecond:   2,
		BurstSize:       3,
		CleanupInterval: time.Hour,
		EntryTTL:        10 * time.Second,
		Now:             clock,
	})
	defer limiter.Stop()

	ctx := context.Background()
	makeReq := func(ip string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://edge.local/items", nil)
		r.RemoteAddr = ip + ":44321"
		return r
	}

	// Burst of 3 succeeds, 4th is rejected with 429.
	for i := range 3 {
		if dec := limiter.Inspect(ctx, makeReq("203.0.113.10")); !dec.Allowed {
			t.Fatalf("burst request %d unexpectedly blocked", i)
		}
	}
	if dec := limiter.Inspect(ctx, makeReq("203.0.113.10")); dec.Allowed || dec.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst exhausted, got %+v", dec)
	}

	// Independent IP still has its own burst.
	if dec := limiter.Inspect(ctx, makeReq("203.0.113.11")); !dec.Allowed {
		t.Fatal("expected independent IP to be allowed")
	}

	// After 500ms at 2 req/sec, 1 token refills.
	advance(500 * time.Millisecond)
	if dec := limiter.Inspect(ctx, makeReq("203.0.113.10")); !dec.Allowed {
		t.Fatal("expected 1 token refilled after 500ms")
	}

	// Stale eviction clears buckets older than EntryTTL.
	advance(15 * time.Second)
	if evicted := limiter.EvictStale(); evicted != 2 || limiter.Len() != 0 {
		t.Fatalf("expected 2 evicted buckets and Len=0, got evicted=%d len=%d", evicted, limiter.Len())
	}
}

func TestTokenBucketLimiterTrustForwardedFor(t *testing.T) {
	t.Parallel()

	untrusted := NewTokenBucketLimiter(RateLimiterConfig{
		RatePerSecond:     1,
		BurstSize:         1,
		TrustForwardedFor: false,
	})
	defer untrusted.Stop()

	r1 := httptest.NewRequest(http.MethodGet, "http://edge.local/", nil)
	r1.RemoteAddr = "10.0.0.1:1000"
	r1.Header.Set("X-Forwarded-For", "198.51.100.1")

	r2 := httptest.NewRequest(http.MethodGet, "http://edge.local/", nil)
	r2.RemoteAddr = "10.0.0.1:1001"
	r2.Header.Set("X-Forwarded-For", "198.51.100.2")

	if !untrusted.Inspect(context.Background(), r1).Allowed {
		t.Fatal("expected r1 allowed")
	}
	if untrusted.Inspect(context.Background(), r2).Allowed {
		t.Fatal("expected r2 blocked because X-Forwarded-For is untrusted and RemoteAddr IP is shared")
	}

	trusted := NewTokenBucketLimiter(RateLimiterConfig{
		RatePerSecond:     1,
		BurstSize:         1,
		TrustForwardedFor: true,
	})
	defer trusted.Stop()

	if !trusted.Inspect(context.Background(), r1).Allowed || !trusted.Inspect(context.Background(), r2).Allowed {
		t.Fatal("expected distinct X-Forwarded-For IPs to have separate buckets when trusted")
	}
}

func TestWAFBlocksAttacksAndAllowsBenignTraffic(t *testing.T) {
	t.Parallel()

	waf, err := NewWAF(WAFConfig{
		MaxHeaderBytes:     1024,
		BlockPathTraversal: true,
		BlockSQLi:          true,
		ExtraPatterns:      []string{`(?i)eval\(`},
	})
	if err != nil {
		t.Fatalf("NewWAF: %v", err)
	}

	ctx := context.Background()
	blockedCases := []struct {
		name     string
		target   string
		headers  map[string]string
		wantCode int
		wantRule string
	}{
		{
			name:     "direct path traversal",
			target:   "http://edge.local/static/../../etc/passwd",
			wantCode: http.StatusForbidden,
			wantRule: "path_traversal",
		},
		{
			name:     "double encoded path traversal",
			target:   "http://edge.local/static/%252e%252e/%252e%252e/etc/shadow",
			wantCode: http.StatusForbidden,
			wantRule: "path_traversal",
		},
		{
			name:     "sqli union select",
			target:   "http://edge.local/items?id=1%20UNION%20SELECT%20password%20FROM%20users",
			wantCode: http.StatusForbidden,
			wantRule: "sqli",
		},
		{
			name:     "sqli boolean tautology",
			target:   "http://edge.local/login?user=admin'%20OR%20'1'='1",
			wantCode: http.StatusForbidden,
			wantRule: "sqli",
		},
		{
			name:     "custom waf pattern",
			target:   "http://edge.local/api?q=eval(1)",
			wantCode: http.StatusForbidden,
			wantRule: "custom_waf",
		},
		{
			name:     "oversized headers",
			target:   "http://edge.local/ok",
			headers:  map[string]string{"X-Big": strings.Repeat("a", 1200)},
			wantCode: http.StatusRequestHeaderFieldsTooLarge,
			wantRule: "oversized_headers",
		},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			dec := waf.Inspect(ctx, req)
			if dec.Allowed {
				t.Fatalf("expected request %q to be blocked", tc.target)
			}
			if dec.StatusCode != tc.wantCode || dec.Rule != tc.wantRule {
				t.Fatalf("got code=%d rule=%q, want code=%d rule=%q", dec.StatusCode, dec.Rule, tc.wantCode, tc.wantRule)
			}
		})
	}

	benign := []string{
		"http://edge.local/api/v1/products/42?sort=price&category=usb-c-hubs",
		"http://edge.local/blog/how-cdn-caching-works-and-or-scales",
		"http://edge.local/assets/app.v1.2.3.js",
	}
	for _, target := range benign {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if dec := waf.Inspect(ctx, req); !dec.Allowed {
			t.Fatalf("benign request %q unexpectedly blocked: %+v", target, dec)
		}
	}
}

func TestSecurityHeadersAndConcurrencyRace(t *testing.T) {
	t.Parallel()

	hdr := make(http.Header)
	ApplySecurityHeaders(hdr, true)
	if hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if hdr.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options header")
	}
	if hdr.Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected HSTS header when TLS is enabled")
	}

	limiter := NewTokenBucketLimiter(RateLimiterConfig{
		RatePerSecond:   1000,
		BurstSize:       1000,
		CleanupInterval: 5 * time.Millisecond,
		EntryTTL:        5 * time.Millisecond,
	})
	defer limiter.Stop()

	waf, err := NewWAF(WAFConfig{MaxHeaderBytes: 4096, BlockPathTraversal: true, BlockSQLi: true})
	if err != nil {
		t.Fatalf("NewWAF: %v", err)
	}
	chain := NewChain(limiter, waf)

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				req := httptest.NewRequest(http.MethodGet, "http://edge.local/items?page=1", nil)
				req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", (id+i)%20)
				chain.Inspect(context.Background(), req)
			}
		}(g)
	}
	wg.Wait()
}
