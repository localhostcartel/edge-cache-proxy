package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/localhostcartel/edge-cache-proxy/internal/cache"
)

func TestAdminPurgeAuthenticationAndInvalidation(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := cache.NewShardedStore(cache.ShardedConfig{
		Shards:         4,
		MaxBytes:       1 << 20,
		MaxObjectBytes: 64 << 10,
		Now:            func() time.Time { return now },
	})

	ctx := context.Background()
	store.Set(ctx, "GET|edge|/products/1", &cache.Entry{
		URLPath:    "/products/1",
		StatusCode: http.StatusOK,
		Body:       []byte("p1"),
		StoredAt:   now,
		ExpiresAt:  now.Add(time.Minute),
		StaleUntil: now.Add(time.Minute),
		Tags:       []string{"catalog", "p1"},
	})
	store.Set(ctx, "GET|edge|/assets/app.js", &cache.Entry{
		URLPath:    "/assets/app.js",
		StatusCode: http.StatusOK,
		Body:       []byte("js"),
		StoredAt:   now,
		ExpiresAt:  now.Add(time.Minute),
		StaleUntil: now.Add(time.Minute),
		Tags:       []string{"static"},
	})
	store.Set(ctx, "GET|edge|/keep", &cache.Entry{
		URLPath:    "/keep",
		StatusCode: http.StatusOK,
		Body:       []byte("keep"),
		StoredAt:   now,
		ExpiresAt:  now.Add(time.Minute),
		StaleUntil: now.Add(time.Minute),
		Tags:       []string{"other"},
	})

	admin := NewAdminHandler(store, "super-secret-test-token", nil)

	t.Run("rejects non-POST", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/purge", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405, got %d", rec.Code)
		}
	})

	t.Run("rejects missing or invalid bearer token", func(t *testing.T) {
		t.Parallel()
		for _, auth := range []string{"", "Basic abc", "Bearer wrong-token"} {
			req := httptest.NewRequest(http.MethodPost, "/admin/purge", strings.NewReader(`{"surrogate_keys":["catalog"]}`))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			admin.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("auth=%q: expected 401, got %d", auth, rec.Code)
			}
		}
	})

	t.Run("rejects empty targets", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/admin/purge", strings.NewReader(`{"surrogate_keys":[""],"prefixes":[]}`))
		req.Header.Set("Authorization", "Bearer super-secret-test-token")
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
	})

	t.Run("purges by surrogate key and prefix", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/admin/purge", strings.NewReader(`{"surrogate_keys":["catalog"],"prefixes":["/assets/"]}`))
		req.Header.Set("Authorization", "Bearer super-secret-test-token")
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
		}
		var out PurgeResponse
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if out.PurgedKeys != 1 || out.PurgedPrefixes != 1 || out.PurgedEntries != 2 {
			t.Fatalf("unexpected purge response: %+v", out)
		}
		if store.Len() != 1 {
			t.Fatalf("expected 1 remaining entry (/keep), got %d", store.Len())
		}
	})
}
