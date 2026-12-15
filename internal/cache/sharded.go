package cache

import (
	"container/list"
	"context"
	"hash/fnv"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultEntryOverheadBytes int64 = 128

// ShardedConfig configures a ShardedStore.
type ShardedConfig struct {
	Shards         int
	MaxBytes       int64
	MaxObjectBytes int64
	Now            func() time.Time
}

// ShardedStore is a concurrency-safe, sharded in-memory LRU/TTL cache supporting
// stale-while-revalidate windows, prefix invalidation, and surrogate-key tagging.
type ShardedStore struct {
	shards         []*cacheShard
	maxObjectBytes int64
	now            func() time.Time
}

type cacheShard struct {
	mu        sync.Mutex
	maxBytes  int64
	usedBytes int64
	lru       *list.List
	items     map[string]*list.Element
	tagIndex  map[string]map[string]struct{}
}

type shardItem struct {
	entry *Entry
}

// NewShardedStore constructs a ShardedStore partitioned across cfg.Shards buckets.
func NewShardedStore(cfg ShardedConfig) *ShardedStore {
	shards := cfg.Shards
	if shards <= 0 {
		shards = 64
	}
	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 128 << 20
	}
	maxObj := cfg.MaxObjectBytes
	if maxObj <= 0 {
		maxObj = 4 << 20
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	perShardMax := maxBytes / int64(shards)
	if perShardMax < 1 {
		perShardMax = 1
	}

	s := &ShardedStore{
		shards:         make([]*cacheShard, shards),
		maxObjectBytes: maxObj,
		now:            nowFn,
	}
	for i := range shards {
		// Distribute any remainder bytes across the first shards.
		limit := perShardMax
		if int64(i) < maxBytes%int64(shards) {
			limit++
		}
		s.shards[i] = &cacheShard{
			maxBytes: limit,
			lru:      list.New(),
			items:    make(map[string]*list.Element),
			tagIndex: make(map[string]map[string]struct{}),
		}
	}
	return s
}

func (s *ShardedStore) shardFor(key string) *cacheShard {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	idx := h.Sum64() % uint64(len(s.shards))
	return s.shards[idx]
}

// Get retrieves a cached entry and evaluates whether it is fresh (HIT), within
// stale-while-revalidate (STALE), or expired/absent (MISS).
func (s *ShardedStore) Get(_ context.Context, key string) (*Entry, Status, bool) {
	sh := s.shardFor(key)
	now := s.now()

	sh.mu.Lock()
	defer sh.mu.Unlock()

	elem, ok := sh.items[key]
	if !ok {
		return nil, StatusMiss, false
	}

	entry := elem.Value.(*shardItem).entry
	if now.Before(entry.ExpiresAt) {
		sh.lru.MoveToFront(elem)
		return cloneEntryForRead(entry), StatusHit, true
	}

	if now.Before(entry.StaleUntil) {
		sh.lru.MoveToFront(elem)
		return cloneEntryForRead(entry), StatusStale, true
	}

	// Past both freshness and SWR window: evict eagerly.
	sh.removeElement(elem)
	return nil, StatusMiss, false
}

// Set inserts or replaces an entry in the shard, enforcing MaxObjectBytes and
// evicting least-recently-used items when the shard exceeds its byte budget.
func (s *ShardedStore) Set(_ context.Context, key string, entry *Entry) {
	if entry == nil {
		return
	}

	stored := cloneEntryForStore(key, entry)
	if stored.SizeBytes > s.maxObjectBytes {
		return
	}

	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if stored.SizeBytes > sh.maxBytes {
		return
	}

	if existing, ok := sh.items[key]; ok {
		sh.removeElement(existing)
	}

	elem := sh.lru.PushFront(&shardItem{entry: stored})
	sh.items[key] = elem
	sh.usedBytes += stored.SizeBytes
	sh.indexTags(key, stored.Tags)

	for sh.usedBytes > sh.maxBytes {
		tail := sh.lru.Back()
		if tail == nil {
			break
		}
		sh.removeElement(tail)
	}
}

// PurgeByPrefix invalidates all entries whose URLPath starts with prefix.
func (s *ShardedStore) PurgeByPrefix(_ context.Context, prefix string) int {
	if prefix == "" {
		return 0
	}
	purged := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		for elem := sh.lru.Front(); elem != nil; {
			next := elem.Next()
			entry := elem.Value.(*shardItem).entry
			if strings.HasPrefix(entry.URLPath, prefix) {
				sh.removeElement(elem)
				purged++
			}
			elem = next
		}
		sh.mu.Unlock()
	}
	return purged
}

// PurgeByKey invalidates all entries tagged with surrogateKey across all shards.
func (s *ShardedStore) PurgeByKey(_ context.Context, surrogateKey string) int {
	if surrogateKey == "" {
		return 0
	}
	purged := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		keysMap, ok := sh.tagIndex[surrogateKey]
		if ok {
			keys := make([]string, 0, len(keysMap))
			for k := range keysMap {
				keys = append(keys, k)
			}
			for _, k := range keys {
				if elem, exists := sh.items[k]; exists {
					sh.removeElement(elem)
					purged++
				}
			}
		}
		sh.mu.Unlock()
	}
	return purged
}

// Len returns the current number of stored entries across all shards.
func (s *ShardedStore) Len() int {
	total := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		total += len(sh.items)
		sh.mu.Unlock()
	}
	return total
}

// Bytes returns the total tracked byte footprint across all shards.
func (s *ShardedStore) Bytes() int64 {
	var total int64
	for _, sh := range s.shards {
		sh.mu.Lock()
		total += sh.usedBytes
		sh.mu.Unlock()
	}
	return total
}

func (sh *cacheShard) indexTags(key string, tags []string) {
	for _, tag := range tags {
		bucket, ok := sh.tagIndex[tag]
		if !ok {
			bucket = make(map[string]struct{})
			sh.tagIndex[tag] = bucket
		}
		bucket[key] = struct{}{}
	}
}

func (sh *cacheShard) removeElement(elem *list.Element) {
	item := elem.Value.(*shardItem)
	entry := item.entry
	delete(sh.items, entry.Key)
	sh.lru.Remove(elem)
	sh.usedBytes -= entry.SizeBytes
	if sh.usedBytes < 0 {
		sh.usedBytes = 0
	}
	for _, tag := range entry.Tags {
		if bucket, ok := sh.tagIndex[tag]; ok {
			delete(bucket, entry.Key)
			if len(bucket) == 0 {
				delete(sh.tagIndex, tag)
			}
		}
	}
}

func cloneEntryForStore(key string, src *Entry) *Entry {
	cp := *src
	cp.Key = key
	if src.Header != nil {
		cp.Header = src.Header.Clone()
	} else {
		cp.Header = make(http.Header)
	}
	cp.Body = slices.Clone(src.Body)
	cp.Tags = slices.Clone(src.Tags)
	if cp.StaleUntil.Before(cp.ExpiresAt) {
		cp.StaleUntil = cp.ExpiresAt
	}
	cp.SizeBytes = estimateEntrySize(&cp)
	return &cp
}

func cloneEntryForRead(src *Entry) *Entry {
	cp := *src
	cp.Header = src.Header.Clone()
	// Body and Tags are immutable after Set, so sharing the backing slice avoids
	// allocating a full payload copy on every cache hit.
	return &cp
}

func estimateEntrySize(e *Entry) int64 {
	size := defaultEntryOverheadBytes + int64(len(e.Key)) + int64(len(e.URLPath)) + int64(len(e.Body))
	for k, vv := range e.Header {
		size += int64(len(k))
		for _, v := range vv {
			size += int64(len(v))
		}
	}
	for _, t := range e.Tags {
		size += int64(len(t))
	}
	return size
}
