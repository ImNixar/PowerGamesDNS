package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCachePutLookupFlush(t *testing.T) {
	c := NewCache(1000, 1, 3600)
	defer c.Close()

	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	rr, _ := dns.NewRR("example.com. 120 IN A 93.184.216.34")
	resp.Answer = append(resp.Answer, rr)

	c.Put(req.Question[0], resp)
	got, stale := c.Lookup(req.Question[0])
	if got == nil || stale || len(got.Answer) != 1 {
		t.Fatalf("expected fresh cache hit, got=%v stale=%v", got, stale)
	}

	c.Flush()
	got, _ = c.Lookup(req.Question[0])
	if got != nil {
		t.Fatal("expected cache miss after Flush")
	}
}

func TestCacheServeStaleTriggersRefresh(t *testing.T) {
	c := NewCache(1000, 1, 3600)
	defer c.Close()
	c.SetStaleWindow(10 * time.Second)

	refreshed := make(chan struct{}, 1)
	c.SetRefresher(func(q dns.Question) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetQuestion(q.Name, q.Qtype)
		rr, _ := dns.NewRR("stale.example. 60 IN A 1.2.3.4")
		m.Answer = append(m.Answer, rr)
		select {
		case refreshed <- struct{}{}:
		default:
		}
		return m, nil
	})

	req := new(dns.Msg)
	req.SetQuestion("stale.example.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetReply(req)
	rr, _ := dns.NewRR("stale.example. 1 IN A 5.6.7.8")
	resp.Answer = append(resp.Answer, rr)
	c.Put(req.Question[0], resp)

	// Force entry expired inside stale window
	key := cacheKey(req.Question[0])
	sh := c.shardFor(key)
	sh.mu.Lock()
	sh.entries[key].expireAt = time.Now().Add(-1 * time.Second)
	sh.mu.Unlock()

	got, stale := c.Lookup(req.Question[0])
	if got == nil || !stale {
		t.Fatalf("expected stale hit, got=%v stale=%v", got, stale)
	}
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for background refresh")
	}
}
