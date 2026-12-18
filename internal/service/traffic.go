package service

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

const (
	defaultFlushInterval = 30 * time.Second
	bytesPerGB           = float64(1 << 30)
)

type trafficLedger struct {
	mu      sync.RWMutex
	entries map[string]*atomic.Uint64
}

func newTrafficLedger() *trafficLedger {
	return &trafficLedger{
		entries: make(map[string]*atomic.Uint64),
	}
}

func (l *trafficLedger) add(clientID string, n uint64) {
	if clientID == "" || n == 0 {
		return
	}
	l.mu.RLock()
	counter, ok := l.entries[clientID]
	l.mu.RUnlock()
	if ok {
		counter.Add(n)
		return
	}
	l.mu.Lock()
	counter, ok = l.entries[clientID]
	if !ok {
		counter = &atomic.Uint64{}
		l.entries[clientID] = counter
	}
	l.mu.Unlock()
	counter.Add(n)
}

func (l *trafficLedger) peek(clientID string) uint64 {
	l.mu.RLock()
	c := l.entries[clientID]
	l.mu.RUnlock()
	if c == nil {
		return 0
	}
	return c.Load()
}

func (l *trafficLedger) take(clientID string) uint64 {
	l.mu.RLock()
	c := l.entries[clientID]
	l.mu.RUnlock()
	if c == nil {
		return 0
	}
	return c.Swap(0)
}

func (l *trafficLedger) drain() map[string]uint64 {
	l.mu.RLock()
	out := make(map[string]uint64, len(l.entries))
	for id, c := range l.entries {
		if v := c.Swap(0); v > 0 {
			out[id] = v
		}
	}
	l.mu.RUnlock()
	return out
}

func quotaExceededFor(limitGB float64, usedBytes uint64) bool {
	if limitGB <= 0 {
		return false
	}
	return float64(usedBytes) >= limitGB*bytesPerGB
}

// AddTraffic records bytes transferred on behalf of a subscriber in memory.
func (s *ClientService) AddTraffic(clientID string, bytes uint64) {
	s.traffic.add(clientID, bytes)
}

// FlushTraffic persists all pending traffic deltas to BoltDB in one transaction.
func (s *ClientService) FlushTraffic() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	deltas := s.traffic.drain()
	if len(deltas) == 0 {
		return nil
	}
	unapplied, err := s.db.AddClientTraffic(deltas)
	if len(unapplied) > 0 {
		for id, v := range unapplied {
			s.traffic.add(id, v)
		}
	}
	if err != nil {
		return err
	}
	return s.ReloadCache()
}

// StartTrafficFlusher launches a periodic flusher and returns a stop func that performs a final synchronous flush.
func (s *ClientService) StartTrafficFlusher(interval time.Duration) func() {
	if interval <= 0 {
		interval = defaultFlushInterval
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = s.FlushTraffic()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
			_ = s.FlushTraffic()
		})
	}
}

// QuotaExceeded evaluates live quota status including unflushed in-memory bytes.
func (s *ClientService) QuotaExceeded(client *database.Client) bool {
	if client == nil || client.TrafficLimitGB <= 0 {
		return false
	}
	total := client.TrafficUsedBytes + s.traffic.peek(client.ID)
	return quotaExceededFor(client.TrafficLimitGB, total)
}
