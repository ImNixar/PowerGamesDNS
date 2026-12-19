package service

import (
	"errors"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

var ErrInvalidTrafficCycle = errors.New("traffic_reset_cycle must be empty, daily, weekly, or monthly")

const maxCatchUpCycles = 100_000

// NormalizeTrafficCycle validates and canonicalizes cycle values.
func NormalizeTrafficCycle(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none":
		return "", nil
	case "daily", "day":
		return "daily", nil
	case "weekly", "week":
		return "weekly", nil
	case "monthly", "month":
		return "monthly", nil
	default:
		return "", ErrInvalidTrafficCycle
	}
}

func addMonthsClamped(anchor time.Time, months int) time.Time {
	y, m, d := anchor.Date()
	totalMonths := int(m) - 1 + months
	ny := y + totalMonths/12
	nm := time.Month(totalMonths%12 + 1)
	if totalMonths < 0 && totalMonths%12 != 0 {
		ny--
		nm += 12
	}
	lastDay := daysInMonth(ny, nm)
	if d > lastDay {
		d = lastDay
	}
	return time.Date(ny, nm, d, anchor.Hour(), anchor.Minute(), anchor.Second(), anchor.Nanosecond(), anchor.Location())
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// NextTrafficReset returns the next scheduled reset boundary after now.
func NextTrafficReset(cycle string, anchor time.Time, resetCount int, now time.Time) time.Time {
	if cycle == "" || anchor.IsZero() {
		return time.Time{}
	}
	for step := resetCount + 1; step < resetCount+maxCatchUpCycles; step++ {
		var boundary time.Time
		switch cycle {
		case "daily":
			boundary = anchor.AddDate(0, 0, step)
		case "weekly":
			boundary = anchor.AddDate(0, 0, step*7)
		case "monthly":
			boundary = addMonthsClamped(anchor, step)
		default:
			return time.Time{}
		}
		if boundary.After(now) {
			return boundary
		}
	}
	return time.Time{}
}

func dueTrafficResets(c database.Client, now time.Time) (int, bool) {
	if c.TrafficResetCycle == "" || c.TrafficResetAnchor.IsZero() {
		return 0, false
	}
	steps := 0
	for i := 1; i <= maxCatchUpCycles; i++ {
		step := c.TrafficResetCount + i
		var boundary time.Time
		switch c.TrafficResetCycle {
		case "daily":
			boundary = c.TrafficResetAnchor.AddDate(0, 0, step)
		case "weekly":
			boundary = c.TrafficResetAnchor.AddDate(0, 0, step*7)
		case "monthly":
			boundary = addMonthsClamped(c.TrafficResetAnchor, step)
		default:
			return 0, false
		}
		if boundary.After(now) {
			break
		}
		steps++
	}
	return steps, steps > 0
}

// StartExpirationWatcher sweeps expired subscriptions and due quota cycle resets every interval.
func (s *ClientService) StartExpirationWatcher(interval time.Duration) func() {
	if interval <= 0 {
		interval = time.Minute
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
			case now := <-t.C:
				_, _ = s.SweepClients(now)
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

// SweepClients disables expired clients and rolls over due traffic cycles.
func (s *ClientService) SweepClients(now time.Time) (bool, error) {
	clients, err := s.db.ListClients()
	if err != nil {
		return false, err
	}
	changed := false
	for _, c := range clients {
		dirty := false
		if c.Enabled && !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			c.Enabled = false
			dirty = true
		}
		if steps, due := dueTrafficResets(c, now); due && (c.ExpiresAt.IsZero() || now.Before(c.ExpiresAt)) {
			pending := s.traffic.takeSplit(c.ID)
			c.TrafficPrevCycle = c.TrafficUsedBytes + pending.Total
			c.TrafficUsedBytes = 0
			c.TrafficDownBytes = 0
			c.TrafficUpBytes = 0
			c.TrafficResetCount += steps
			dirty = true
		}
		if dirty {
			if err := s.db.SaveClient(c); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	if changed {
		_ = s.ReloadCache()
	}
	return changed, nil
}
