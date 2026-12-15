package cache

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func BenchmarkShardedStoreGetParallel(b *testing.B) {
	store := NewShardedStore(ShardedConfig{
		Shards:         64,
		MaxBytes:       64 << 20,
		MaxObjectBytes: 4 << 20,
	})
	now := time.Now()
	ctx := context.Background()

	for i := range 256 {
		key := fmt.Sprintf("GET|edge|/items/%d", i)
		store.Set(ctx, key, &Entry{
			URLPath:    fmt.Sprintf("/items/%d", i),
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       []byte(`{"ok":true}`),
			StoredAt:   now,
			ExpiresAt:  now.Add(5 * time.Minute),
			StaleUntil: now.Add(10 * time.Minute),
		})
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			key := fmt.Sprintf("GET|edge|/items/%d", i%256)
			_, status, ok := store.Get(ctx, key)
			if !ok || status != StatusHit {
				b.Fatalf("expected HIT for %s, got ok=%v status=%s", key, ok, status)
			}
			i++
		}
	})
}
