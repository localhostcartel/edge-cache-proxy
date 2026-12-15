package cache

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestBuildKeyNormalizesHostAndQuery(t *testing.T) {
	t.Parallel()

	r1 := httptest.NewRequest(http.MethodGet, "http://Edge.Example.com/api/items?b=2&a=1&a=0", nil)
	r2 := httptest.NewRequest(http.MethodGet, "http://edge.example.com/api/items?a=1&b=2&a=0", nil)
	r3 := httptest.NewRequest(http.MethodHead, "http://edge.example.com/api/items?a=0&a=1&b=2", nil)

	k1 := BuildKey(r1)
	k2 := BuildKey(r2)
	k3 := BuildKey(r3)

	if k1 != k2 {
		t.Fatalf("expected equivalent keys, got %q vs %q", k1, k2)
	}
	if k1 == k3 {
		t.Fatalf("expected distinct keys for GET vs HEAD, both got %q", k1)
	}
}

func TestCacheControlParsingAndEvaluation(t *testing.T) {
	t.Parallel()

	t.Run("s-maxage overrides max-age and parses swr and tags", func(t *testing.T) {
		t.Parallel()
		hdr := make(http.Header)
		hdr.Add("Cache-Control", `public, max-age=10, s-maxage=60, stale-while-revalidate=30`)
		hdr.Add("Surrogate-Key", "catalog item-42")
		hdr.Add("Surrogate-Key", "item-42 homepage")

		pol := EvaluateResponse(httptest.NewRequest(http.MethodGet, "http://edge.local/items", nil), http.StatusOK, hdr, 5*time.Second)
		if !pol.Storeable {
			t.Fatal("expected storeable policy")
		}
		if pol.FreshTTL != 60*time.Second {
			t.Fatalf("expected s-maxage 60s, got %v", pol.FreshTTL)
		}
		if pol.SWRWindow != 30*time.Second {
			t.Fatalf("expected swr 30s, got %v", pol.SWRWindow)
		}
		if len(pol.Tags) != 3 {
			t.Fatalf("expected 3 deduplicated surrogate keys, got %v", pol.Tags)
		}
	})

	t.Run("no-store, private, Vary: *, and Authorization block caching", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodGet, "http://edge.local/secret", nil)
		hdr := http.Header{"Cache-Control": []string{"no-store, max-age=60"}}
		if pol := EvaluateResponse(req, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected no-store response not to be storeable")
		}

		hdr = http.Header{"Cache-Control": []string{"private, max-age=60"}}
		if pol := EvaluateResponse(req, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected private response not to be storeable")
		}

		hdr = http.Header{"Cache-Control": []string{"public, max-age=60"}, "Vary": []string{"Accept-Encoding, *"}}
		if pol := EvaluateResponse(req, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected Vary: * response not to be storeable")
		}

		hdr = http.Header{"Cache-Control": []string{"public, max-age=60"}, "Vary": []string{"Cookie"}}
		if pol := EvaluateResponse(req, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected Vary: Cookie response not to be storeable")
		}

		hdr = http.Header{"Cache-Control": []string{"public, max-age=60"}, "Set-Cookie": []string{"sid=secret; HttpOnly"}}
		if pol := EvaluateResponse(req, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected Set-Cookie response not to be storeable even when marked public")
		}

		authReq := httptest.NewRequest(http.MethodGet, "http://edge.local/profile", nil)
		authReq.Header.Set("Authorization", "Bearer tok")
		hdr = http.Header{"Cache-Control": []string{"max-age=60"}}
		if pol := EvaluateResponse(authReq, http.StatusOK, hdr, 10*time.Second); pol.Storeable {
			t.Fatal("expected Authorization request without public/s-maxage not to be storeable")
		}
	})
}

func TestShardedStoreTTLAndSWRTransitions(t *testing.T) {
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

	store := NewShardedStore(ShardedConfig{
		Shards:         8,
		MaxBytes:       1 << 20,
		MaxObjectBytes: 64 << 10,
		Now:            clock,
	})

	ctx := context.Background()
	store.Set(ctx, "k1", &Entry{
		URLPath:    "/assets/app.js",
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/javascript"}},
		Body:       []byte("console.log('edge');"),
		StoredAt:   clock(),
		ExpiresAt:  clock().Add(10 * time.Second),
		StaleUntil: clock().Add(25 * time.Second),
		Tags:       []string{"assets", "release-1"},
	})

	// Fresh HIT
	got, st, ok := store.Get(ctx, "k1")
	if !ok || st != StatusHit || string(got.Body) != "console.log('edge');" {
		t.Fatalf("expected HIT, got ok=%v status=%s", ok, st)
	}

	// Within SWR window -> STALE
	advance(12 * time.Second)
	got, st, ok = store.Get(ctx, "k1")
	if !ok || st != StatusStale || got == nil {
		t.Fatalf("expected STALE, got ok=%v status=%s", ok, st)
	}

	// Past SWR window -> MISS and evicted
	advance(15 * time.Second)
	_, st, ok = store.Get(ctx, "k1")
	if ok || st != StatusMiss {
		t.Fatalf("expected MISS after SWR expiry, got ok=%v status=%s", ok, st)
	}
	if store.Len() != 0 || store.Bytes() != 0 {
		t.Fatalf("expected evicted cache to be empty, len=%d bytes=%d", store.Len(), store.Bytes())
	}
}

func TestShardedStoreLRUEvictionAndPurge(t *testing.T) {
	t.Parallel()

	now := time.Now()
	store := NewShardedStore(ShardedConfig{
		Shards:         1, // single shard makes LRU capacity deterministic
		MaxBytes:       600,
		MaxObjectBytes: 400,
		Now:            func() time.Time { return now },
	})

	ctx := context.Background()
	payload := make([]byte, 120)
	for i := 1; i <= 3; i++ {
		key := fmt.Sprintf("k%d", i)
		store.Set(ctx, key, &Entry{
			URLPath:    fmt.Sprintf("/items/%d", i),
			StatusCode: http.StatusOK,
			Body:       payload,
			StoredAt:   now,
			ExpiresAt:  now.Add(time.Minute),
			StaleUntil: now.Add(time.Minute),
			Tags:       []string{"batch", fmt.Sprintf("item-%d", i)},
		})
	}

	// k1 should have been evicted by LRU when k3 pushed shard over 600 bytes.
	if _, _, ok := store.Get(ctx, "k1"); ok {
		t.Fatal("expected k1 to be evicted by LRU")
	}
	if _, _, ok := store.Get(ctx, "k2"); !ok {
		t.Fatal("expected k2 to remain in cache")
	}

	// Purge by surrogate key
	purged := store.PurgeByKey(ctx, "item-2")
	if purged != 1 {
		t.Fatalf("expected 1 entry purged by surrogate key, got %d", purged)
	}
	if _, _, ok := store.Get(ctx, "k2"); ok {
		t.Fatal("expected k2 to be purged")
	}

	// Purge by prefix
	purged = store.PurgeByPrefix(ctx, "/items/3")
	if purged != 1 {
		t.Fatalf("expected 1 entry purged by prefix, got %d", purged)
	}
	if store.Len() != 0 {
		t.Fatalf("expected empty store after purges, got len=%d", store.Len())
	}
}

func TestShardedStoreConcurrentAccessRace(t *testing.T) {
	t.Parallel()

	store := NewShardedStore(ShardedConfig{
		Shards:         16,
		MaxBytes:       1 << 20,
		MaxObjectBytes: 64 << 10,
	})
	ctx := context.Background()
	now := time.Now()

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				key := fmt.Sprintf("key-%d", (id+i)%20)
				store.Set(ctx, key, &Entry{
					URLPath:    fmt.Sprintf("/p/%d", i%10),
					StatusCode: http.StatusOK,
					Header:     http.Header{"X-Test": []string{"1"}},
					Body:       []byte("concurrent-payload"),
					StoredAt:   now,
					ExpiresAt:  now.Add(time.Minute),
					StaleUntil: now.Add(2 * time.Minute),
					Tags:       []string{fmt.Sprintf("tag-%d", i%5)},
				})
				store.Get(ctx, key)
				if i%25 == 0 {
					store.PurgeByKey(ctx, "tag-0")
					store.PurgeByPrefix(ctx, "/p/1")
				}
			}
		}(g)
	}
	wg.Wait()
}
