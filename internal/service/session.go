package service

import (
	"sync"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
)

const DefaultSessionIdleTimeout = 2 * time.Hour

type sessionRecord struct {
	username  string
	createdAt time.Time
	lastSeen  time.Time
	expiresAt time.Time
}

// SessionManager manages in-memory dashboard sessions with hard TTL and sliding idle timeout.
type SessionManager struct {
	mu       sync.RWMutex
	ttl      time.Duration
	idleTTL  time.Duration
	sessions map[string]*sessionRecord
	stopCh   chan struct{}
	once     sync.Once
}

// NewSessionManager creates a SessionManager with absolute ttl (e.g. 24h).
func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	sm := &SessionManager{
		ttl:      ttl,
		idleTTL:  DefaultSessionIdleTimeout,
		sessions: make(map[string]*sessionRecord),
		stopCh:   make(chan struct{}),
	}
	go sm.cleanupLoop()
	return sm
}

// SetIdleTimeout adjusts the idle timeout live, clamped to [1m, ttl].
func (m *SessionManager) SetIdleTimeout(d time.Duration) {
	if d < time.Minute {
		d = time.Minute
	}
	if d > m.ttl {
		d = m.ttl
	}
	m.mu.Lock()
	m.idleTTL = d
	m.mu.Unlock()
}

// Create mints a new cryptographically random session token for username.
func (m *SessionManager) Create(username string) (string, error) {
	tok, err := crypto.GenerateSessionToken()
	if err != nil {
		return "", err
	}
	now := time.Now()
	m.mu.Lock()
	m.sessions[tok] = &sessionRecord{
		username:  username,
		createdAt: now,
		lastSeen:  now,
		expiresAt: now.Add(m.ttl),
	}
	m.mu.Unlock()
	return tok, nil
}

// Validate checks token existence, hard expiration, and sliding idle expiration.
func (m *SessionManager) Validate(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	now := time.Now()

	m.mu.RLock()
	rec, ok := m.sessions[token]
	idle := m.idleTTL
	if !ok {
		m.mu.RUnlock()
		return "", false
	}
	if now.After(rec.expiresAt) || now.Sub(rec.lastSeen) > idle {
		m.mu.RUnlock()
		m.Delete(token)
		return "", false
	}
	touchAfter := idle / 4
	if touchAfter > time.Minute {
		touchAfter = time.Minute
	}
	needsTouch := now.Sub(rec.lastSeen) >= touchAfter
	user := rec.username
	m.mu.RUnlock()

	if needsTouch {
		m.mu.Lock()
		if cur, still := m.sessions[token]; still {
			cur.lastSeen = now
		}
		m.mu.Unlock()
	}
	return user, true
}

// Delete revokes a single session token.
func (m *SessionManager) Delete(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

// DeleteAll revokes every active dashboard session.
func (m *SessionManager) DeleteAll() {
	m.mu.Lock()
	m.sessions = make(map[string]*sessionRecord)
	m.mu.Unlock()
}

func (m *SessionManager) cleanupLoop() {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case now := <-t.C:
			m.mu.Lock()
			for tok, rec := range m.sessions {
				if now.After(rec.expiresAt) || now.Sub(rec.lastSeen) > m.idleTTL {
					delete(m.sessions, tok)
				}
			}
			m.mu.Unlock()
		}
	}
}

func (m *SessionManager) Close() {
	m.once.Do(func() { close(m.stopCh) })
}
