package service

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

const (
	defaultFlushInterval = 30 * time.Second
	bytesPerGB           = float64(1 << 30)
)

type trafficEntry struct {
	pendingTotal atomic.Uint64
	pendingDown  atomic.Uint64
	pendingUp    atomic.Uint64
	sessDown     atomic.Uint64
	sessUp       atomic.Uint64
	prevDown     uint64 // guarded by trafficLedger.rateMu
	prevUp       uint64
	speedDown    atomic.Uint64 // math.Float64bits(KB/s)
	speedUp      atomic.Uint64 // math.Float64bits(KB/s)
}

type trafficLedger struct {
	mu      sync.RWMutex
	rateMu  sync.Mutex
	entries map[string]*trafficEntry
}

func newTrafficLedger() *trafficLedger {
	return &trafficLedger{
		entries: make(map[string]*trafficEntry),
	}
}

func (l *trafficLedger) getOrCreate(clientID string) *trafficEntry {
	l.mu.RLock()
	e, ok := l.entries[clientID]
	l.mu.RUnlock()
	if ok {
		return e
	}
	l.mu.Lock()
	e, ok = l.entries[clientID]
	if !ok {
		e = &trafficEntry{}
		l.entries[clientID] = e
	}
	l.mu.Unlock()
	return e
}

func (l *trafficLedger) add(clientID string, total uint64) {
	if clientID == "" || total == 0 {
		return
	}
	l.getOrCreate(clientID).pendingTotal.Add(total)
}

func (l *trafficLedger) addSplit(clientID string, total, down, up uint64) {
	if clientID == "" || (total == 0 && down == 0 && up == 0) {
		return
	}
	e := l.getOrCreate(clientID)
	if total == 0 {
		total = down + up
	}
	e.pendingTotal.Add(total)
	if down > 0 {
		e.pendingDown.Add(down)
		e.sessDown.Add(down)
	}
	if up > 0 {
		e.pendingUp.Add(up)
		e.sessUp.Add(up)
	}
}

func (l *trafficLedger) restoreSplit(clientID string, d database.TrafficDelta) {
	if clientID == "" || (d.Total == 0 && d.Down == 0 && d.Up == 0) {
		return
	}
	e := l.getOrCreate(clientID)
	if d.Total > 0 {
		e.pendingTotal.Add(d.Total)
	}
	if d.Down > 0 {
		e.pendingDown.Add(d.Down)
	}
	if d.Up > 0 {
		e.pendingUp.Add(d.Up)
	}
}

func (l *trafficLedger) peek(clientID string) uint64 {
	return l.peekSplit(clientID).Total
}

func (l *trafficLedger) peekSplit(clientID string) database.TrafficDelta {
	l.mu.RLock()
	e := l.entries[clientID]
	l.mu.RUnlock()
	if e == nil {
		return database.TrafficDelta{}
	}
	return database.TrafficDelta{
		Total: e.pendingTotal.Load(),
		Down:  e.pendingDown.Load(),
		Up:    e.pendingUp.Load(),
	}
}

func (l *trafficLedger) peekSpeeds(clientID string) (downKBps, upKBps float64) {
	l.mu.RLock()
	e := l.entries[clientID]
	l.mu.RUnlock()
	if e == nil {
		return 0, 0
	}
	return math.Float64frombits(e.speedDown.Load()), math.Float64frombits(e.speedUp.Load())
}

func (l *trafficLedger) takeSplit(clientID string) database.TrafficDelta {
	l.mu.RLock()
	e := l.entries[clientID]
	l.mu.RUnlock()
	if e == nil {
		return database.TrafficDelta{}
	}
	return database.TrafficDelta{
		Total: e.pendingTotal.Swap(0),
		Down:  e.pendingDown.Swap(0),
		Up:    e.pendingUp.Swap(0),
	}
}

func (l *trafficLedger) drainSplit() map[string]database.TrafficDelta {
	l.mu.RLock()
	out := make(map[string]database.TrafficDelta, len(l.entries))
	for id, e := range l.entries {
		tot := e.pendingTotal.Swap(0)
		down := e.pendingDown.Swap(0)
		up := e.pendingUp.Swap(0)
		if tot > 0 || down > 0 || up > 0 {
			out[id] = database.TrafficDelta{Total: tot, Down: down, Up: up}
		}
	}
	l.mu.RUnlock()
	return out
}

func (l *trafficLedger) sampleRates(elapsedSec float64) {
	if elapsedSec <= 0 {
		elapsedSec = 1.0
	}
	l.rateMu.Lock()
	defer l.rateMu.Unlock()

	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.entries {
		curDown := e.sessDown.Load()
		curUp := e.sessUp.Load()
		var dKBps, uKBps float64
		if curDown >= e.prevDown {
			dKBps = float64(curDown-e.prevDown) / 1024.0 / elapsedSec
		}
		if curUp >= e.prevUp {
			uKBps = float64(curUp-e.prevUp) / 1024.0 / elapsedSec
		}
		e.prevDown = curDown
		e.prevUp = curUp
		e.speedDown.Store(math.Float64bits(dKBps))
		e.speedUp.Store(math.Float64bits(uKBps))
	}
}

func quotaExceededFor(limitGB float64, usedBytes uint64) bool {
	if limitGB <= 0 {
		return false
	}
	return float64(usedBytes) >= limitGB*bytesPerGB
}

// AddTraffic records bytes transferred on behalf of a subscriber in memory (legacy undirected API).
func (s *ClientService) AddTraffic(clientID string, bytes uint64) {
	s.traffic.add(clientID, bytes)
}

// AddTrafficDirection records download (target->client) and upload (client->target) bytes in memory.
func (s *ClientService) AddTrafficDirection(clientID string, downBytes, upBytes uint64) {
	s.traffic.addSplit(clientID, downBytes+upBytes, downBytes, upBytes)
}

// SampleTrafficRates updates per-client live download and upload KB/s rates.
func (s *ClientService) SampleTrafficRates(elapsedSec float64) {
	s.traffic.sampleRates(elapsedSec)
}

// FlushTraffic persists all pending traffic deltas (including download/upload split) to BoltDB in one transaction.
func (s *ClientService) FlushTraffic() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	deltas := s.traffic.drainSplit()
	if len(deltas) == 0 {
		return nil
	}
	unapplied, err := s.db.AddClientTrafficSplit(deltas)
	if len(unapplied) > 0 {
		for id, v := range unapplied {
			s.traffic.restoreSplit(id, v)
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
