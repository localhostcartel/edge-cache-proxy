package security

import (
	"context"
	"hash/fnv"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const defaultLimiterShards = 32

// RateLimiterConfig configures the per-IP token-bucket rate limiter.
type RateLimiterConfig struct {
	RatePerSecond     float64
	BurstSize         int
	CleanupInterval   time.Duration
	EntryTTL          time.Duration
	TrustForwardedFor bool
	Now               func() time.Time
}

// TokenBucketLimiter enforces per-client-IP token-bucket rate limits across
// sharded buckets with background eviction of stale entries.
type TokenBucketLimiter struct {
	shards            []*limiterShard
	ratePerSecond     float64
	burstSize         float64
	entryTTL          time.Duration
	trustForwardedFor bool
	now               func() time.Time

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

type limiterShard struct {
	mu      sync.Mutex
	buckets map[string]*ipBucket
}

type ipBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// NewTokenBucketLimiter initializes a sharded token-bucket limiter and starts
// its background stale-entry eviction loop. Call Stop on shutdown.
func NewTokenBucketLimiter(cfg RateLimiterConfig) *TokenBucketLimiter {
	rate := cfg.RatePerSecond
	if rate <= 0 {
		rate = 50
	}
	burst := cfg.BurstSize
	if burst <= 0 {
		burst = 100
	}
	cleanupInterval := cfg.CleanupInterval
	if cleanupInterval <= 0 {
		cleanupInterval = time.Minute
	}
	entryTTL := cfg.EntryTTL
	if entryTTL <= 0 {
		entryTTL = 5 * time.Minute
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	shards := make([]*limiterShard, defaultLimiterShards)
	for i := range shards {
		shards[i] = &limiterShard{
			buckets: make(map[string]*ipBucket),
		}
	}

	l := &TokenBucketLimiter{
		shards:            shards,
		ratePerSecond:     rate,
		burstSize:         float64(burst),
		entryTTL:          entryTTL,
		trustForwardedFor: cfg.TrustForwardedFor,
		now:               nowFn,
		stopCh:            make(chan struct{}),
	}

	l.wg.Add(1)
	go l.cleanupLoop(cleanupInterval)
	return l
}

// Stop terminates the background eviction goroutine and waits for it to exit.
func (l *TokenBucketLimiter) Stop() {
	l.stopOnce.Do(func() {
		close(l.stopCh)
	})
	l.wg.Wait()
}

// Inspect enforces the token-bucket limit for the request's client IP.
func (l *TokenBucketLimiter) Inspect(_ context.Context, r *http.Request) Decision {
	ip := extractClientIP(r, l.trustForwardedFor)
	if l.Allow(ip) {
		return Decision{Allowed: true}
	}
	return Decision{
		Allowed:    false,
		StatusCode: http.StatusTooManyRequests,
		Reason:     "rate limit exceeded",
		Rule:       "rate_limit",
	}
}

// Allow checks and consumes one token for the specified client IP.
func (l *TokenBucketLimiter) Allow(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	now := l.now()
	sh := l.shardFor(ip)

	sh.mu.Lock()
	defer sh.mu.Unlock()

	b, ok := sh.buckets[ip]
	if !ok {
		b = &ipBucket{
			tokens:     l.burstSize,
			lastRefill: now,
			lastSeen:   now,
		}
		sh.buckets[ip] = b
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.ratePerSecond
		if b.tokens > l.burstSize {
			b.tokens = l.burstSize
		}
		b.lastRefill = now
	}
	b.lastSeen = now

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// EvictStale removes client buckets idle longer than EntryTTL and returns the
// number of evicted entries.
func (l *TokenBucketLimiter) EvictStale() int {
	cutoff := l.now().Add(-l.entryTTL)
	evicted := 0
	for _, sh := range l.shards {
		sh.mu.Lock()
		for ip, b := range sh.buckets {
			if b.lastSeen.Before(cutoff) {
				delete(sh.buckets, ip)
				evicted++
			}
		}
		sh.mu.Unlock()
	}
	return evicted
}

// Len returns the number of active tracked IP buckets.
func (l *TokenBucketLimiter) Len() int {
	total := 0
	for _, sh := range l.shards {
		sh.mu.Lock()
		total += len(sh.buckets)
		sh.mu.Unlock()
	}
	return total
}

func (l *TokenBucketLimiter) shardFor(ip string) *limiterShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ip))
	return l.shards[h.Sum32()%uint32(len(l.shards))]
}

func (l *TokenBucketLimiter) cleanupLoop(interval time.Duration) {
	defer l.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-l.stopCh:
			return
		case <-ticker.C:
			l.EvictStale()
		}
	}
}

func extractClientIP(r *http.Request, trustXFF bool) string {
	if trustXFF {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				candidate := strings.TrimSpace(part)
				if addr, err := netip.ParseAddr(candidate); err == nil {
					return addr.Unmap().String()
				}
			}
		}
	}

	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}
