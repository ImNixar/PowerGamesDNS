package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/proxy"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/sysmetrics"
)

const (
	maxSSEClients    = 64
	recentLogCap     = 100
	sseWriteDeadline = 15 * time.Second
	sseKeepAlive     = 25 * time.Second
)

// LiveStats aggregates runtime metrics across DNS, Cache, SNI Relay, Upstreams, and Host.
type LiveStats struct {
	UptimeSeconds     int64                   `json:"uptime_seconds"`
	TotalQueries      uint64                  `json:"total_queries"`
	QPS               float64                 `json:"qps"`
	RateLimited       uint64                  `json:"rate_limited"`
	Cache             cache.Stats             `json:"cache"`
	Proxy             proxy.Stats             `json:"proxy"`
	SpeedInKBps       float64                 `json:"speed_in_kbps"`
	SpeedOutKBps      float64                 `json:"speed_out_kbps"`
	ProcessCPUPercent float64                 `json:"process_cpu_percent"`
	ProcessMemMB      float64                 `json:"process_mem_mb"`
	System            sysmetrics.Snapshot     `json:"system"`
	Latency           LatencySummary          `json:"latency"`
	LatencyUncached   LatencySummary          `json:"latency_uncached"`
	Upstreams         []upstream.UpstreamStat `json:"upstreams"`
	Goroutines        int                     `json:"goroutines"`
}

// StatsService tracks QPS, latency histograms, process/system telemetry, and SSE subscribers.
type StatsService struct {
	startedAt     time.Time
	cache         *cache.Cache
	upstreams     *upstream.UpstreamPool
	proxySrv      *proxy.Server
	rlCountFn     func() uint64
	clientSampler func(elapsedSec float64)

	totalQueries   atomic.Uint64
	queryIDSeq     atomic.Uint64
	latencyAll     latencyHistogram
	latencyResolve latencyHistogram

	mu           sync.RWMutex
	qpsWindow    [10]uint64
	qpsIdx       int
	lastTotalQ   uint64
	qps          float64
	lastBytesIn  uint64
	lastBytesOut uint64
	speedInKBps  float64
	speedOutKBps float64
	procCPU      float64
	procMemMB    float64

	recentMu   sync.RWMutex
	recentLogs []database.QueryLogItem

	sseMu      sync.Mutex
	sseClients map[chan []byte]struct{}

	stopCh chan struct{}
	once   sync.Once
}

// NewStatsService starts the 1-second telemetry sampling loop.
func NewStatsService(c *cache.Cache, u *upstream.UpstreamPool, p *proxy.Server, rlCountFn func() uint64) *StatsService {
	s := &StatsService{
		startedAt:  time.Now(),
		cache:      c,
		upstreams:  u,
		proxySrv:   p,
		rlCountFn:  rlCountFn,
		sseClients: make(map[chan []byte]struct{}),
		stopCh:     make(chan struct{}),
	}
	go s.telemetryLoop()
	return s
}

// SetClientSampler registers a per-second callback to compute live per-subscriber upload/download rates.
func (s *StatsService) SetClientSampler(fn func(elapsedSec float64)) {
	s.mu.Lock()
	s.clientSampler = fn
	s.mu.Unlock()
}

func (s *StatsService) RecordQuery() {
	s.totalQueries.Add(1)
}

func (s *StatsService) RecordLatency(totalMs float64, uncached bool) {
	s.latencyAll.record(totalMs)
	if uncached {
		s.latencyResolve.record(totalMs)
	}
}

func (s *StatsService) LogQuery(item database.QueryLogItem) {
	item.ID = s.queryIDSeq.Add(1)

	s.recentMu.Lock()
	if len(s.recentLogs) >= recentLogCap {
		copy(s.recentLogs, s.recentLogs[1:])
		s.recentLogs[recentLogCap-1] = item
	} else {
		s.recentLogs = append(s.recentLogs, item)
	}
	s.recentMu.Unlock()

	s.sseMu.Lock()
	hasListeners := len(s.sseClients) > 0
	s.sseMu.Unlock()
	if !hasListeners {
		return
	}

	payload, err := json.Marshal(item)
	if err != nil {
		return
	}
	frame := []byte("event: query\ndata: " + string(payload) + "\n\n")

	s.sseMu.Lock()
	for ch := range s.sseClients {
		select {
		case ch <- frame:
		default:
			// Drop frame for slow SSE consumer rather than blocking DNS path.
		}
	}
	s.sseMu.Unlock()
}

// RecentQueries returns up to recentLogCap most recent in-memory query entries.
func (s *StatsService) RecentQueries() []database.QueryLogItem {
	s.recentMu.RLock()
	defer s.recentMu.RUnlock()
	out := make([]database.QueryLogItem, len(s.recentLogs))
	copy(out, s.recentLogs)
	return out
}

// ServeSSE streams live DNS queries over Server-Sent Events with bounded per-write deadlines.
func (s *StatsService) ServeSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := make(chan []byte, 64)
	s.sseMu.Lock()
	if len(s.sseClients) >= maxSSEClients {
		s.sseMu.Unlock()
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many live stream subscribers", http.StatusServiceUnavailable)
		return
	}
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, ch)
		s.sseMu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	writeFrame := func(b []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline))
		_, err := w.Write(b)
		if err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	if hist, err := json.Marshal(s.RecentQueries()); err == nil {
		if !writeFrame([]byte("event: history\ndata: " + string(hist) + "\n\n")) {
			return
		}
	}

	ka := time.NewTicker(sseKeepAlive)
	defer ka.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return
		case frame := <-ch:
			if !writeFrame(frame) {
				return
			}
		case <-ka.C:
			if !writeFrame([]byte(": keep-alive\n\n")) {
				return
			}
		}
	}
}

func (s *StatsService) telemetryLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()

	prevCPU, hasCPU := readProcessCPUTime()
	prevTime := time.Now()
	lastRateAt := prevTime
	var cpuWindow [5]float64
	cpuIdx := 0
	cpuSamples := 0
	tick := 0

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-t.C:
			tick++
			curQ := s.totalQueries.Load()

			rateElapsed := now.Sub(lastRateAt).Seconds()
			if rateElapsed <= 0 {
				rateElapsed = 1.0
			}
			lastRateAt = now

			var bytesIn, bytesOut uint64
			if s.proxySrv != nil {
				ps := s.proxySrv.GetStats()
				bytesIn = ps.BytesReceived
				bytesOut = ps.BytesSent
			}

			var cpuAvg float64
			if curCPU, ok := readProcessCPUTime(); ok {
				if hasCPU {
					wall := now.Sub(prevTime).Seconds()
					if wall > 0 && curCPU >= prevCPU {
						pct := (curCPU - prevCPU).Seconds() / wall * 100.0
						cpuWindow[cpuIdx] = pct
						cpuIdx = (cpuIdx + 1) % len(cpuWindow)
						if cpuSamples < len(cpuWindow) {
							cpuSamples++
						}
					}
				}
				prevCPU = curCPU
				hasCPU = true
				prevTime = now
			}
			if cpuSamples > 0 {
				var sum float64
				for i := 0; i < cpuSamples; i++ {
					sum += cpuWindow[i]
				}
				cpuAvg = sum / float64(cpuSamples)
			}

			memMB := readProcessMemMB(tick%5 == 0)

			s.mu.Lock()
			deltaQ := curQ - s.lastTotalQ
			s.lastTotalQ = curQ
			s.qpsWindow[s.qpsIdx] = deltaQ
			s.qpsIdx = (s.qpsIdx + 1) % len(s.qpsWindow)
			var sumQ uint64
			for _, v := range s.qpsWindow {
				sumQ += v
			}
			s.qps = float64(sumQ) / float64(len(s.qpsWindow))

			if bytesIn >= s.lastBytesIn {
				s.speedInKBps = float64(bytesIn-s.lastBytesIn) / 1024.0 / rateElapsed
			}
			if bytesOut >= s.lastBytesOut {
				s.speedOutKBps = float64(bytesOut-s.lastBytesOut) / 1024.0 / rateElapsed
			}
			s.lastBytesIn = bytesIn
			s.lastBytesOut = bytesOut
			s.procCPU = cpuAvg
			if memMB > 0 {
				s.procMemMB = memMB
			}
			sampler := s.clientSampler
			s.mu.Unlock()
			if sampler != nil {
				sampler(rateElapsed)
			}
		}
	}
}

func readProcessMemMB(allowMemStats bool) float64 {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		v := samples[0].Value.Uint64()
		if v > 0 {
			return float64(v) / (1024.0 * 1024.0)
		}
	}
	if allowMemStats {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return float64(ms.Sys) / (1024.0 * 1024.0)
	}
	return 0
}

// GetLiveStats returns a complete point-in-time telemetry snapshot.
func (s *StatsService) GetLiveStats() LiveStats {
	s.mu.RLock()
	qps := s.qps
	sin := s.speedInKBps
	sout := s.speedOutKBps
	cpu := s.procCPU
	mem := s.procMemMB
	s.mu.RUnlock()

	var cs cache.Stats
	if s.cache != nil {
		cs = s.cache.GetStats()
	}
	var ps proxy.Stats
	if s.proxySrv != nil {
		ps = s.proxySrv.GetStats()
	}
	var us []upstream.UpstreamStat
	if s.upstreams != nil {
		us = s.upstreams.GetUpstreamStats()
	}
	var rl uint64
	if s.rlCountFn != nil {
		rl = s.rlCountFn()
	}

	return LiveStats{
		UptimeSeconds:     int64(time.Since(s.startedAt).Seconds()),
		TotalQueries:      s.totalQueries.Load(),
		QPS:               float64(int(qps*10)) / 10.0,
		RateLimited:       rl,
		Cache:             cs,
		Proxy:             ps,
		SpeedInKBps:       float64(int(sin*10)) / 10.0,
		SpeedOutKBps:      float64(int(sout*10)) / 10.0,
		ProcessCPUPercent: float64(int(cpu*10)) / 10.0,
		ProcessMemMB:      float64(int(mem*10)) / 10.0,
		System:            sysmetrics.Sample(),
		Latency:           s.latencyAll.summary(),
		LatencyUncached:   s.latencyResolve.summary(),
		Upstreams:         us,
		Goroutines:        runtime.NumGoroutine(),
	}
}

// Close shuts down the telemetry loop cleanly.
func (s *StatsService) Close() {
	s.once.Do(func() {
		close(s.stopCh)
	})
}

func FormatLatencySummary(ls LatencySummary) string {
	return fmt.Sprintf("p50=%.2fms p95=%.2fms p99=%.2fms", ls.P50Ms, ls.P95Ms, ls.P99Ms)
}
