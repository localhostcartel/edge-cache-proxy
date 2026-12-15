package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
	"github.com/localhostcartel/edge-cache-proxy/internal/config"
	"github.com/localhostcartel/edge-cache-proxy/internal/security"
)

func BenchmarkProxyWarmCacheHit(b *testing.B) {
	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		b.Fatal(err)
	}

	store := cache.NewShardedStore(cache.ShardedConfig{
		Shards:         64,
		MaxBytes:       64 << 20,
		MaxObjectBytes: 4 << 20,
	})

	payload := strings.Repeat(`{"item":"edge-cache-proxy"}`, 16)
	h, err := NewHandler(Options{
		Router:          router,
		Cache:           store,
		SecurityHeaders: true,
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":  []string{"application/json"},
					"Cache-Control": []string{"public, max-age=300"},
				},
				Body: io.NopCloser(strings.NewReader(payload)),
			}, nil
		}),
	})
	if err != nil {
		b.Fatal(err)
	}

	// Prime cache entry.
	prime := httptest.NewRecorder()
	h.ServeHTTP(prime, httptest.NewRequest(http.MethodGet, "http://edge.local/catalog/hot", nil))
	if prime.Header().Get("X-Cache") != "MISS" {
		b.Fatalf("expected MISS on prime, got %q", prime.Header().Get("X-Cache"))
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := httptest.NewRequest(http.MethodGet, "http://edge.local/catalog/hot", nil)
		for pb.Next() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("unexpected status %d", rec.Code)
			}
		}
	})
}

func BenchmarkProxyColdMissSimulated50msOrigin(b *testing.B) {
	router, err := NewStaticRouter(config.UpstreamConfig{
		DefaultTarget: "http://origin.internal:9001",
	})
	if err != nil {
		b.Fatal(err)
	}

	store := cache.NewShardedStore(cache.ShardedConfig{
		Shards:         64,
		MaxBytes:       64 << 20,
		MaxObjectBytes: 4 << 20,
	})

	waf, err := security.NewWAF(security.WAFConfig{
		MaxHeaderBytes:     16384,
		BlockPathTraversal: true,
		BlockSQLi:          true,
	})
	if err != nil {
		b.Fatal(err)
	}

	h, err := NewHandler(Options{
		Router:          router,
		Cache:           store,
		Security:        waf,
		SecurityHeaders: true,
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			time.Sleep(50 * time.Millisecond)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Cache-Control": []string{"public, max-age=60"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://edge.local/item/%d", i), nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", rec.Code)
		}
	}
}
