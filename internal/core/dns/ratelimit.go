package dns

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

const (
	rateLimitBuckets  = 1 << 13 // 8192 fixed buckets
	minRateLimitBurst = 20.0
)

type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// RateLimiter enforces per-source QPS limits in fixed bounded memory using randomized maphash.
type RateLimiter struct {
	seed    maphash.Seed
	rate    float64
	burst   float64
	buckets [rateLimitBuckets]tokenBucket
}

// NewRateLimiter builds a bounded rate limiter; qps <= 0 disables rate limiting (returns nil).
func NewRateLimiter(qps int) *RateLimiter {
	if qps <= 0 {
		return nil
	}
	burst := float64(qps) * 2.0
	if burst < minRateLimitBurst {
		burst = minRateLimitBurst
	}
	return &RateLimiter{
		seed:  maphash.MakeSeed(),
		rate:  float64(qps),
		burst: burst,
	}
}

func (l *RateLimiter) allow(clientIP, peerIP string) bool {
	if l == nil {
		return true
	}
	if isLoopbackIP(peerIP) {
		return true
	}
	key := clientIP
	if key == "" {
		key = peerIP
	}
	if key == "" {
		return false
	}

	idx := maphash.String(l.seed, key) & (rateLimitBuckets - 1)
	b := &l.buckets[idx]
	now := time.Now()

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.last.IsZero() {
		b.tokens = l.burst - 1.0
		b.last = now
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func isLoopbackIP(raw string) bool {
	if raw == "" {
		return false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}
