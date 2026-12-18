package cache

import (
	"hash/maphash"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	numShards  = 64
	maxNameLen = 255
)

type cacheEntry struct {
	msg      *dns.Msg
	created  time.Time
	expireAt time.Time
	origTTL  uint32
}

type cacheShard struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
}

// Cache is a 64-shard bounded DNS cache with serve-stale and predictive background prefetch.
type Cache struct {
	shards         [numShards]cacheShard
	seed           maphash.Seed
	maxSize        int
	minTTL         uint32
	maxTTL         uint32
	staleForNs     atomic.Int64
	hits           atomic.Uint64
	misses         atomic.Uint64
	staleServed    atomic.Uint64
	refreshStarted atomic.Uint64
	refreshFailed  atomic.Uint64
	refreshDropped atomic.Uint64
	generation     atomic.Uint64

	refreshMu  sync.RWMutex
	refreshFn  func(dns.Question) (*dns.Msg, error)
	flightMu   sync.Mutex
	inflight   map[string]struct{}
	refreshSem chan struct{}

	stopCh chan struct{}
	once   sync.Once
}

// Stats reports cache and prefetch counters.
type Stats struct {
	Size           int     `json:"size"`
	MaxSize        int     `json:"max_size"`
	Hits           uint64  `json:"hits"`
	Misses         uint64  `json:"misses"`
	HitRatePercent float64 `json:"hit_rate_percent"`
	StaleServed    uint64  `json:"stale_served"`
	RefreshStarted uint64  `json:"refresh_started"`
	RefreshFailed  uint64  `json:"refresh_failed"`
	RefreshDropped uint64  `json:"refresh_dropped"`
}

// NewCache creates a sharded DNS cache.
func NewCache(maxSize, minTTL, maxTTL int) *Cache {
	if maxSize <= 0 {
		maxSize = 25000
	}
	if minTTL <= 0 {
		minTTL = 60
	}
	if maxTTL < minTTL {
		maxTTL = 86400
	}
	c := &Cache{
		seed:       maphash.MakeSeed(),
		maxSize:    maxSize,
		minTTL:     uint32(minTTL),
		maxTTL:     uint32(maxTTL),
		inflight:   make(map[string]struct{}),
		refreshSem: make(chan struct{}, maxRefreshWorkers),
		stopCh:     make(chan struct{}),
	}
	c.staleForNs.Store(int64(defaultStaleWindow))
	for i := range c.shards {
		c.shards[i].entries = make(map[string]*cacheEntry)
	}
	go c.cleanupLoop()
	return c
}

// SetStaleWindow configures how long expired entries remain servable during background refresh.
func (c *Cache) SetStaleWindow(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.staleForNs.Store(int64(d))
}

func (c *Cache) staleWindow() time.Duration {
	return time.Duration(c.staleForNs.Load())
}

// SetRefresher wires the upstream refresh callback used for serve-stale & prefetching.
func (c *Cache) SetRefresher(fn func(dns.Question) (*dns.Msg, error)) {
	c.refreshMu.Lock()
	c.refreshFn = fn
	c.refreshMu.Unlock()
}

func (c *Cache) refresher() func(dns.Question) (*dns.Msg, error) {
	c.refreshMu.RLock()
	fn := c.refreshFn
	c.refreshMu.RUnlock()
	return fn
}

func (c *Cache) shardCap() int {
	capPerShard := c.maxSize / numShards
	if capPerShard < 1 {
		return 1
	}
	return capPerShard
}

func (c *Cache) shardFor(key string) *cacheShard {
	h := maphash.String(c.seed, key)
	return &c.shards[h%numShards]
}

func cacheKey(q dns.Question) string {
	var stack [maxNameLen + 4]byte
	nameLen := len(q.Name)
	var buf []byte
	if nameLen <= maxNameLen {
		buf = stack[:4+nameLen]
	} else {
		buf = make([]byte, 4+nameLen)
	}
	buf[0] = byte(q.Qtype >> 8)
	buf[1] = byte(q.Qtype)
	buf[2] = byte(q.Qclass >> 8)
	buf[3] = byte(q.Qclass)
	for i := 0; i < nameLen; i++ {
		ch := q.Name[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		buf[4+i] = ch
	}
	return string(buf)
}

// Put admits NOERROR and NXDOMAIN responses into the cache.
func (c *Cache) Put(q dns.Question, msg *dns.Msg) {
	if msg == nil || len(msg.Question) == 0 || msg.Truncated {
		return
	}
	if msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		return
	}
	ttl := c.effectiveTTL(msg)
	if ttl == 0 {
		return
	}
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}

	clone := msg.Copy()
	key := cacheKey(q)
	shard := c.shardFor(key)
	now := time.Now()

	shard.mu.Lock()
	if _, exists := shard.entries[key]; !exists && len(shard.entries) >= c.shardCap() {
		c.evictLocked(shard, now)
	}
	shard.entries[key] = &cacheEntry{
		msg:      clone,
		created:  now,
		expireAt: now.Add(time.Duration(ttl) * time.Second),
		origTTL:  ttl,
	}
	shard.mu.Unlock()
}

// Get performs a cache lookup without triggering background refresh.
func (c *Cache) Get(q dns.Question) (*dns.Msg, bool) {
	key := cacheKey(q)
	shard := c.shardFor(key)
	now := time.Now()

	shard.mu.RLock()
	entry, ok := shard.entries[key]
	if !ok {
		shard.mu.RUnlock()
		c.misses.Add(1)
		return nil, false
	}
	if now.After(entry.expireAt) {
		shard.mu.RUnlock()
		c.reclaimExpired(shard, key, now)
		c.misses.Add(1)
		return nil, false
	}
	clone := entry.msg.Copy()
	elapsed := uint32(now.Sub(entry.created).Seconds())
	shard.mu.RUnlock()

	adjustTTLs(clone, elapsed)
	c.hits.Add(1)
	return clone, true
}

// ClampTTLs clamps non-OPT, non-zero RR TTLs in place to [minTTL, maxTTL].
func (c *Cache) ClampTTLs(msg *dns.Msg) {
	if msg == nil {
		return
	}
	clampSection := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT || h.Ttl == 0 {
				continue
			}
			if h.Ttl < c.minTTL {
				h.Ttl = c.minTTL
			} else if h.Ttl > c.maxTTL {
				h.Ttl = c.maxTTL
			}
		}
	}
	clampSection(msg.Answer)
	clampSection(msg.Ns)
	clampSection(msg.Extra)
}

func (c *Cache) effectiveTTL(msg *dns.Msg) uint32 {
	if msg.Rcode == dns.RcodeNameError || len(msg.Answer) == 0 {
		for _, rr := range msg.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				m := soa.Hdr.Ttl
				if soa.Minttl < m {
					m = soa.Minttl
				}
				return m
			}
		}
	}
	var minFound uint32
	hasRR := false
	scan := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if !hasRR || h.Ttl < minFound {
				minFound = h.Ttl
				hasRR = true
			}
		}
	}
	scan(msg.Answer)
	scan(msg.Ns)
	scan(msg.Extra)
	if !hasRR {
		return c.minTTL
	}
	return minFound
}

func adjustTTLs(msg *dns.Msg, elapsed uint32) {
	dec := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > elapsed+1 {
				h.Ttl -= elapsed
			} else {
				h.Ttl = 1
			}
		}
	}
	dec(msg.Answer)
	dec(msg.Ns)
	dec(msg.Extra)
}

func (c *Cache) evictLocked(shard *cacheShard, now time.Time) {
	for k, e := range shard.entries {
		if now.After(e.expireAt) {
			delete(shard.entries, k)
		}
	}
	for len(shard.entries) >= c.shardCap() {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, e := range shard.entries {
			if first || e.expireAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = e.expireAt
				first = false
			}
		}
		if first {
			break
		}
		delete(shard.entries, oldestKey)
	}
}

func (c *Cache) reclaimExpired(shard *cacheShard, key string, now time.Time) {
	shard.mu.Lock()
	if e, ok := shard.entries[key]; ok && now.After(e.expireAt) {
		delete(shard.entries, key)
	}
	shard.mu.Unlock()
}

// Flush removes all cached entries and increments generation to cancel stale in-flight refreshes.
func (c *Cache) Flush() {
	c.generation.Add(1)
	for i := range c.shards {
		c.shards[i].mu.Lock()
		c.shards[i].entries = make(map[string]*cacheEntry)
		c.shards[i].mu.Unlock()
	}
}

// Size returns the approximate total number of entries across all shards.
func (c *Cache) Size() int {
	total := 0
	for i := range c.shards {
		c.shards[i].mu.RLock()
		total += len(c.shards[i].entries)
		c.shards[i].mu.RUnlock()
	}
	return total
}

// GetStats returns a snapshot of cache counters.
func (c *Cache) GetStats() Stats {
	hits := c.hits.Load()
	misses := c.misses.Load()
	var rate float64
	if hits+misses > 0 {
		rate = float64(hits) / float64(hits+misses) * 100.0
	}
	return Stats{
		Size:           c.Size(),
		MaxSize:        c.maxSize,
		Hits:           hits,
		Misses:         misses,
		HitRatePercent: rate,
		StaleServed:    c.staleServed.Load(),
		RefreshStarted: c.refreshStarted.Load(),
		RefreshFailed:  c.refreshFailed.Load(),
		RefreshDropped: c.refreshDropped.Load(),
	}
}

func (c *Cache) cleanupLoop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-t.C:
			cutoff := now.Add(-c.staleWindow())
			for i := range c.shards {
				s := &c.shards[i]
				s.mu.Lock()
				for k, e := range s.entries {
					if cutoff.After(e.expireAt) {
						delete(s.entries, k)
					}
				}
				s.mu.Unlock()
			}
		}
	}
}

// Close stops the background sweeper goroutine.
func (c *Cache) Close() {
	c.once.Do(func() {
		close(c.stopCh)
	})
}

func normalizeQuestionKey(q dns.Question) dns.Question {
	q.Name = strings.ToLower(q.Name)
	return q
}
