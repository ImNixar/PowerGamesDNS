package cache

import (
	"time"

	"github.com/miekg/dns"
)

const (
	defaultStaleWindow = 30 * time.Second
	staleAnswerTTL     = 5
	maxRefreshWorkers  = 64
	prefetchFraction   = 10
)

// Lookup returns a cached DNS message (possibly stale) and triggers predictive refresh if near expiry.
func (c *Cache) Lookup(q dns.Question) (*dns.Msg, bool) {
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

	expired := now.After(entry.expireAt)
	staleWin := c.staleWindow()
	servable := !expired || (staleWin > 0 && now.Before(entry.expireAt.Add(staleWin)))
	refresh := c.refresher()

	if !servable || (expired && refresh == nil) {
		shard.mu.RUnlock()
		c.reclaimExpired(shard, key, now)
		c.misses.Add(1)
		return nil, false
	}

	clone := entry.msg.Copy()
	elapsed := uint32(now.Sub(entry.created).Seconds())
	needPrefetch := expired || entry.expireAt.Sub(now) <= prefetchLead(entry.origTTL)
	shard.mu.RUnlock()

	if needPrefetch && refresh != nil {
		c.startRefresh(q, key, refresh)
	}

	c.hits.Add(1)
	if expired {
		c.staleServed.Add(1)
		setTTLs(clone, staleAnswerTTL)
		return clone, true
	}

	adjustTTLs(clone, elapsed)
	return clone, false
}

func prefetchLead(origTTL uint32) time.Duration {
	life := time.Duration(origTTL) * time.Second
	lead := life / prefetchFraction
	if lead < 2*time.Second {
		lead = 2 * time.Second
	}
	if lead > 30*time.Second {
		lead = 30 * time.Second
	}
	if half := life / 2; lead > half {
		lead = half
	}
	return lead
}

func setTTLs(msg *dns.Msg, ttl uint32) {
	setSec := func(rrs []dns.RR) {
		for _, rr := range rrs {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			h.Ttl = ttl
		}
	}
	setSec(msg.Answer)
	setSec(msg.Ns)
	setSec(msg.Extra)
}

func (c *Cache) startRefresh(q dns.Question, key string, refresh func(dns.Question) (*dns.Msg, error)) {
	c.flightMu.Lock()
	if _, active := c.inflight[key]; active {
		c.flightMu.Unlock()
		return
	}
	c.inflight[key] = struct{}{}
	c.flightMu.Unlock()

	select {
	case c.refreshSem <- struct{}{}:
		c.refreshStarted.Add(1)
		gen := c.generation.Load()
		go c.runRefresh(q, key, gen, refresh)
	default:
		c.flightMu.Lock()
		delete(c.inflight, key)
		c.flightMu.Unlock()
		c.refreshDropped.Add(1)
	}
}

func (c *Cache) runRefresh(q dns.Question, key string, gen uint64, refresh func(dns.Question) (*dns.Msg, error)) {
	defer func() {
		if r := recover(); r != nil {
			c.refreshFailed.Add(1)
		}
		<-c.refreshSem
		c.flightMu.Lock()
		delete(c.inflight, key)
		c.flightMu.Unlock()
	}()

	resp, err := refresh(q)
	if err != nil || resp == nil {
		c.refreshFailed.Add(1)
		return
	}
	if c.generation.Load() != gen {
		return
	}
	c.Put(q, resp)
}
