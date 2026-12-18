package service

import (
	"sync"
	"time"
)

const (
	DefaultMaxFailedAttempts  = 3
	DefaultLoginAttemptWindow = 10 * time.Minute
	DefaultMaxTrackedIPs      = 4096
)

// LoginAttemptTracker throttles repeated failed login attempts per source IP.
type LoginAttemptTracker struct {
	mu          sync.Mutex
	maxAttempts int
	window      time.Duration
	maxIPs      int
	attempts    map[string][]time.Time
}

// NewLoginAttemptTracker constructs a rate-limited lockout tracker.
func NewLoginAttemptTracker(maxAttempts int, window time.Duration) *LoginAttemptTracker {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxFailedAttempts
	}
	if window <= 0 {
		window = DefaultLoginAttemptWindow
	}
	return &LoginAttemptTracker{
		maxAttempts: maxAttempts,
		window:      window,
		maxIPs:      DefaultMaxTrackedIPs,
		attempts:    make(map[string][]time.Time),
	}
}

// IsBlocked reports whether ip currently meets or exceeds the lockout threshold.
func (t *LoginAttemptTracker) IsBlocked(ip string) (bool, time.Duration) {
	if t == nil || ip == "" {
		return false, 0
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	list := t.pruneLocked(ip, now)
	if len(list) < t.maxAttempts {
		return false, 0
	}
	oldest := list[0]
	rem := oldest.Add(t.window).Sub(now)
	if rem < 0 {
		rem = 0
	}
	return true, rem
}

// RecordFailure logs a failed attempt for ip.
func (t *LoginAttemptTracker) RecordFailure(ip string) {
	if t == nil || ip == "" {
		return
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, exists := t.attempts[ip]; !exists && len(t.attempts) >= t.maxIPs {
		t.evictOldestLocked(now)
	}
	list := append(t.pruneLocked(ip, now), now)
	t.attempts[ip] = list
}

// ClearIP resets failed attempts for ip (e.g. upon successful login or admin unlock).
func (t *LoginAttemptTracker) ClearIP(ip string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if ip == "" {
		t.attempts = make(map[string][]time.Time)
	} else {
		delete(t.attempts, ip)
	}
	t.mu.Unlock()
}

// LockedIPs returns currently locked IP addresses.
func (t *LoginAttemptTracker) LockedIPs() []string {
	if t == nil {
		return nil
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []string
	for ip := range t.attempts {
		if len(t.pruneLocked(ip, now)) >= t.maxAttempts {
			out = append(out, ip)
		}
	}
	return out
}

func (t *LoginAttemptTracker) pruneLocked(ip string, now time.Time) []time.Time {
	list := t.attempts[ip]
	if len(list) == 0 {
		return nil
	}
	cutoff := now.Add(-t.window)
	idx := 0
	for idx < len(list) && list[idx].Before(cutoff) {
		idx++
	}
	if idx > 0 {
		list = append([]time.Time(nil), list[idx:]...)
		if len(list) == 0 {
			delete(t.attempts, ip)
			return nil
		}
		t.attempts[ip] = list
	}
	return list
}

func (t *LoginAttemptTracker) evictOldestLocked(now time.Time) {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip := range t.attempts {
		list := t.pruneLocked(ip, now)
		if len(list) == 0 {
			continue
		}
		last := list[len(list)-1]
		if first || last.Before(oldestTime) {
			oldestIP = ip
			oldestTime = last
			first = false
		}
	}
	if oldestIP != "" {
		delete(t.attempts, oldestIP)
	}
}
