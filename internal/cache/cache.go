package cache

import (
	"context"
	"net/http"
	"time"
)

// Status represents the cache evaluation outcome reported in the X-Cache header.
type Status string

const (
	StatusHit    Status = "HIT"
	StatusMiss   Status = "MISS"
	StatusStale  Status = "STALE"
	StatusBypass Status = "BYPASS"
)

// Entry represents a cached HTTP response snapshot.
// Callers must treat returned Header and Body values as read-only.
type Entry struct {
	Key        string
	URLPath    string
	StatusCode int
	Header     http.Header
	Body       []byte
	StoredAt   time.Time
	ExpiresAt  time.Time
	StaleUntil time.Time
	Tags       []string
	SizeBytes  int64
}

// Store defines the decoupled cache contract consumed by the proxy and admin layers.
type Store interface {
	Get(ctx context.Context, key string) (*Entry, Status, bool)
	Set(ctx context.Context, key string, entry *Entry)
	PurgeByPrefix(ctx context.Context, prefix string) int
	PurgeByKey(ctx context.Context, surrogateKey string) int
}
