package service

import (
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

// ClientView enriches database.Client with live pending traffic, quota status, and next cycle reset.
type ClientView struct {
	database.Client
	QuotaExceeded    bool       `json:"quota_exceeded"`
	NextTrafficReset *time.Time `json:"next_traffic_reset,omitempty"`
}

// ViewClient computes a live ClientView for a single client.
func (s *ClientService) ViewClient(c database.Client, now time.Time) ClientView {
	pending := s.traffic.peek(c.ID)
	c.TrafficUsedBytes += pending
	exceeded := quotaExceededFor(c.TrafficLimitGB, c.TrafficUsedBytes)
	var nextReset *time.Time
	if c.TrafficResetCycle != "" && !c.TrafficResetAnchor.IsZero() {
		nr := NextTrafficReset(c.TrafficResetCycle, c.TrafficResetAnchor, c.TrafficResetCount, now)
		if !nr.IsZero() {
			nextReset = &nr
		}
	}
	return ClientView{
		Client:           c,
		QuotaExceeded:    exceeded,
		NextTrafficReset: nextReset,
	}
}

// ListClientViews returns enriched views for all clients.
func (s *ClientService) ListClientViews(now time.Time) ([]ClientView, error) {
	list, err := s.db.ListClients()
	if err != nil {
		return nil, err
	}
	out := make([]ClientView, len(list))
	for i, c := range list {
		out[i] = s.ViewClient(c, now)
	}
	return out, nil
}
