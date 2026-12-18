package service

import (
	"math"
	"sync/atomic"
)

var latencyBoundsMs = []float64{
	0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 15, 25, 40, 60, 100, 150, 250, 500, 1000, 1500, 2000,
}

// LatencySummary exposes histogram percentile metrics.
type LatencySummary struct {
	Count uint64  `json:"count"`
	AvgMs float64 `json:"avg_ms"`
	P50Ms float64 `json:"p50_ms"`
	P95Ms float64 `json:"p95_ms"`
	P99Ms float64 `json:"p99_ms"`
	MaxMs float64 `json:"max_ms"`
}

type latencyHistogram struct {
	buckets [20]atomic.Uint64
	count   atomic.Uint64
	sumUs   atomic.Uint64
	maxUs   atomic.Uint64
}

func (h *latencyHistogram) record(ms float64) {
	if ms < 0 {
		ms = 0
	}
	us := uint64(math.Round(ms * 1000.0))
	h.count.Add(1)
	h.sumUs.Add(us)
	for {
		cur := h.maxUs.Load()
		if us <= cur || h.maxUs.CompareAndSwap(cur, us) {
			break
		}
	}
	idx := len(latencyBoundsMs)
	for i, bound := range latencyBoundsMs {
		if ms <= bound {
			idx = i
			break
		}
	}
	h.buckets[idx].Add(1)
}

func (h *latencyHistogram) summary() LatencySummary {
	cnt := h.count.Load()
	if cnt == 0 {
		return LatencySummary{}
	}
	sumUs := h.sumUs.Load()
	maxUs := h.maxUs.Load()
	var counts [20]uint64
	var total uint64
	for i := range counts {
		c := h.buckets[i].Load()
		counts[i] = c
		total += c
	}
	if total == 0 {
		total = cnt
	}

	pct := func(q float64) float64 {
		target := uint64(math.Ceil(float64(total) * q))
		if target < 1 {
			target = 1
		}
		var acc uint64
		for i, c := range counts {
			acc += c
			if acc >= target {
				if i < len(latencyBoundsMs) {
					return latencyBoundsMs[i]
				}
				return float64(maxUs) / 1000.0
			}
		}
		return float64(maxUs) / 1000.0
	}

	return LatencySummary{
		Count: cnt,
		AvgMs: math.Round((float64(sumUs)/float64(cnt)/1000.0)*100) / 100,
		P50Ms: pct(0.50),
		P95Ms: pct(0.95),
		P99Ms: pct(0.99),
		MaxMs: math.Round((float64(maxUs)/1000.0)*100) / 100,
	}
}
