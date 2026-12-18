package web

import (
	"sync"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
)

const sseTicketTTL = 60 * time.Second

type sseTicket struct {
	username  string
	expiresAt time.Time
}

type sseTicketStore struct {
	mu      sync.Mutex
	tickets map[string]sseTicket
}

func newSSETicketStore() *sseTicketStore {
	return &sseTicketStore{
		tickets: make(map[string]sseTicket),
	}
}

func (s *sseTicketStore) Issue(username string) (string, error) {
	tok, err := crypto.RandomHex(16)
	if err != nil {
		return "", err
	}
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.tickets {
		if now.After(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
	s.tickets[tok] = sseTicket{
		username:  username,
		expiresAt: now.Add(sseTicketTTL),
	}
	s.mu.Unlock()
	return tok, nil
}

func (s *sseTicketStore) Consume(tok string) bool {
	if tok == "" {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.tickets[tok]
	if !ok {
		return false
	}
	delete(s.tickets, tok)
	return now.Before(ent.expiresAt)
}
