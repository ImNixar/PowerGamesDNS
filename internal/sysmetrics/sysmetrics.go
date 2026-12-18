package sysmetrics

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

const Unavailable = -1.0

type Snapshot struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	MemoryUsedMB  float64 `json:"memory_used_mb"`
	MemoryTotalMB float64 `json:"memory_total_mb"`
}

var (
	cpuMu     sync.Mutex
	prevTotal uint64
	prevIdle  uint64
	hasPrev   bool
)

// Sample returns host-wide CPU% and memory usage on Linux, or Unavailable off Linux.
func Sample() Snapshot {
	snap := Snapshot{
		CPUPercent:    Unavailable,
		MemoryPercent: Unavailable,
	}
	if runtime.GOOS != "linux" {
		return snap
	}
	if pct, ok := sampleLinuxCPU(); ok {
		snap.CPUPercent = pct
	}
	if usedMB, totalMB, pct, ok := sampleLinuxMem(); ok {
		snap.MemoryUsedMB = usedMB
		snap.MemoryTotalMB = totalMB
		snap.MemoryPercent = pct
	}
	return snap
}

func sampleLinuxCPU() (float64, bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, false
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, false
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}

	cpuMu.Lock()
	defer cpuMu.Unlock()
	if !hasPrev || total <= prevTotal || idle < prevIdle {
		prevTotal = total
		prevIdle = idle
		hasPrev = true
		return 0, false
	}
	dTotal := total - prevTotal
	dIdle := idle - prevIdle
	prevTotal = total
	prevIdle = idle
	if dTotal == 0 {
		return 0, false
	}
	pct := float64(dTotal-dIdle) / float64(dTotal) * 100.0
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

func sampleLinuxMem() (usedMB, totalMB, pct float64, ok bool) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, false
	}
	var memTotalKB, memAvailKB uint64
	var hasTotal, hasAvail bool
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			if v, err := parseMemInfoKB(line); err == nil {
				memTotalKB = v
				hasTotal = true
			}
		} else if strings.HasPrefix(line, "MemAvailable:") {
			if v, err := parseMemInfoKB(line); err == nil {
				memAvailKB = v
				hasAvail = true
			}
		}
		if hasTotal && hasAvail {
			break
		}
	}
	if !hasTotal || memTotalKB == 0 || !hasAvail {
		return 0, 0, 0, false
	}
	var usedKB uint64
	if memTotalKB > memAvailKB {
		usedKB = memTotalKB - memAvailKB
	}
	totalMB = float64(memTotalKB) / 1024.0
	usedMB = float64(usedKB) / 1024.0
	pct = float64(usedKB) / float64(memTotalKB) * 100.0
	return usedMB, totalMB, pct, true
}

func parseMemInfoKB(line string) (uint64, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseUint(fields[1], 10, 64)
}
