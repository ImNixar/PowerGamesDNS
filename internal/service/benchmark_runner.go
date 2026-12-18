package service

import (
	"sync/atomic"

	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
)

// BenchmarkRunner prevents concurrent upstream benchmark floods.
type BenchmarkRunner struct {
	pool    *upstream.UpstreamPool
	running atomic.Bool
}

// NewBenchmarkRunner creates a single-flight upstream benchmark runner.
func NewBenchmarkRunner(pool *upstream.UpstreamPool) *BenchmarkRunner {
	return &BenchmarkRunner{pool: pool}
}

// Start launches BenchmarkAll asynchronously, returning false if a run is already active.
func (r *BenchmarkRunner) Start() bool {
	if r == nil || r.pool == nil {
		return false
	}
	if !r.running.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer r.running.Store(false)
		r.pool.BenchmarkAll()
	}()
	return true
}

func (r *BenchmarkRunner) Running() bool {
	return r != nil && r.running.Load()
}
