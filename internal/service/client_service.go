package service

import (
	"crypto/subtle"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

var (
	ErrInvalidIP      = errors.New("invalid IP address or CIDR")
	ErrRegisterSecret = errors.New("invalid registration secret")
)

type cidrEntry struct {
	prefix netip.Prefix
	client *database.Client
}

// ProvisionRequest describes parameters for creating a subscriber account.
type ProvisionRequest struct {
	Name              string
	Days              int
	AllowedIP         string
	AllowedIPs        []string
	TrafficLimitGB    float64
	TrafficResetCycle string
	CustomPolicies    []string
	CustomRecords     map[string]string
	Note              string
	SyncMode          string // "secret" or "one_tap"
}

// ClientService manages subscriber CRUD, fast ACL indexing (exact IP + CIDR), and IP binding.
type ClientService struct {
	db       *database.DB
	mu       sync.RWMutex
	allowAll bool
	idMap    map[string]*database.Client
	ipMap    map[string]*database.Client
	cidrList []cidrEntry
	tokenMap map[string]*database.Client
	uuidMap  map[string]*database.Client

	traffic   *trafficLedger
	flushMu   sync.Mutex
	bindMu    sync.Mutex
	bindLocks map[string]*sync.Mutex
}

// NewClientService initializes ClientService and loads all subscribers into memory.
func NewClientService(db *database.DB, allowAll bool) (*ClientService, error) {
	s := &ClientService{
		db:        db,
		allowAll:  allowAll,
		idMap:     make(map[string]*database.Client),
		ipMap:     make(map[string]*database.Client),
		tokenMap:  make(map[string]*database.Client),
		uuidMap:   make(map[string]*database.Client),
		traffic:   newTrafficLedger(),
		bindLocks: make(map[string]*sync.Mutex),
	}
	if err := s.ReloadCache(); err != nil {
		return nil, err
	}
	return s, nil
}

// SetAllowAll updates anonymous-public access mode and persists it.
func (s *ClientService) SetAllowAll(allow bool) error {
	if err := s.db.SetSetting("allow_all", allow); err != nil {
		return err
	}
	s.mu.Lock()
	s.allowAll = allow
	s.mu.Unlock()
	return nil
}

// IsAllowAll reports whether unregistered IPs are allowed as anonymous Public.
func (s *ClientService) IsAllowAll() bool {
	s.mu.RLock()
	v := s.allowAll
	s.mu.RUnlock()
	return v
}

// ReloadCache rebuilds all 4 in-memory lookup indexes plus CIDR entries from BoltDB.
func (s *ClientService) ReloadCache() error {
	clients, err := s.db.ListClients()
	if err != nil {
		return err
	}
	now := time.Now()
	idMap := make(map[string]*database.Client, len(clients))
	ipMap := make(map[string]*database.Client, len(clients))
	tokenMap := make(map[string]*database.Client, len(clients))
	uuidMap := make(map[string]*database.Client, len(clients))
	var cidrs []cidrEntry

	for i := range clients {
		c := clients[i]
		cp := c
		idMap[cp.ID] = &cp
		if cp.Token != "" {
			tokenMap[cp.Token] = &cp
		}
		if cp.UUID != "" {
			uuidMap[cp.UUID] = &cp
		}
		active := cp.Enabled && (cp.ExpiresAt.IsZero() || now.Before(cp.ExpiresAt))
		if active {
			for _, entry := range cp.AllowedIPs {
				if strings.Contains(entry, "/") {
					if pfx, pErr := netip.ParsePrefix(entry); pErr == nil {
						cidrs = append(cidrs, cidrEntry{prefix: pfx.Masked(), client: &cp})
					}
				} else if norm, nErr := NormalizeAllowedIP(entry); nErr == nil {
					ipMap[norm] = &cp
				}
			}
		}
	}

	s.mu.Lock()
	s.idMap = idMap
	s.ipMap = ipMap
	s.cidrList = cidrs
	s.tokenMap = tokenMap
	s.uuidMap = uuidMap
	s.mu.Unlock()
	return nil
}

// IsIPAllowed performs fast O(1) exact IP lookup (or CIDR fallback) under RLock.
// Even in allow_all mode, registered clients are returned so quotas & personal policies still apply.
func (s *ClientService) IsIPAllowed(rawIP string) (bool, *database.Client) {
	ip, _ := NormalizeAllowedIP(rawIP)
	s.mu.RLock()
	allowAll := s.allowAll
	if ip != "" {
		if c, ok := s.ipMap[ip]; ok {
			s.mu.RUnlock()
			return true, c
		}
		if len(s.cidrList) > 0 {
			if addr, err := netip.ParseAddr(ip); err == nil {
				addr = addr.Unmap()
				for _, entry := range s.cidrList {
					if entry.prefix.Contains(addr) {
						s.mu.RUnlock()
						return true, entry.client
					}
				}
			}
		}
	}
	s.mu.RUnlock()
	return allowAll, nil
}

// LookupByToken returns a safe copy of the client for portal read-only views.
func (s *ClientService) LookupByToken(token string) (*database.Client, error) {
	s.mu.RLock()
	c, ok := s.tokenMap[token]
	s.mu.RUnlock()
	if ok {
		cp := *c
		cp.AllowedIPs = append([]string(nil), c.AllowedIPs...)
		return &cp, nil
	}
	return s.db.FindClientByToken(token)
}

// LookupByID returns a live snapshot of a client by ID.
func (s *ClientService) LookupByID(id string) (*database.Client, error) {
	s.mu.RLock()
	c, ok := s.idMap[id]
	s.mu.RUnlock()
	if ok {
		cp := *c
		return &cp, nil
	}
	return s.db.GetClient(id)
}

// NormalizeAllowedIP validates a single IPv4/IPv6 address (stripping optional port/brackets).
func NormalizeAllowedIP(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalidIP
	}
	if strings.HasPrefix(raw, "[") && strings.Contains(raw, "]") {
		if idx := strings.Index(raw, "]"); idx > 0 {
			raw = raw[1:idx]
		}
	} else if strings.Count(raw, ":") == 1 {
		if h, _, ok := strings.Cut(raw, ":"); ok {
			raw = h
		}
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", ErrInvalidIP
	}
	return addr.Unmap().String(), nil
}

// NormalizeAllowedEntry validates either a single IP address or a CIDR prefix (e.g. 192.168.1.0/24).
func NormalizeAllowedEntry(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalidIP
	}
	if strings.Contains(raw, "/") {
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", ErrInvalidIP
		}
		return pfx.Masked().String(), nil
	}
	return NormalizeAllowedIP(raw)
}

// NormalizeAllowedList validates a list of IPs/CIDRs and deduplicates them.
func NormalizeAllowedList(entries []string) ([]string, error) {
	seen := make(map[string]struct{}, len(entries))
	var out []string
	for _, raw := range entries {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		norm, err := NormalizeAllowedEntry(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

// ProvisionClient creates a new subscriber with generated token, UUID, and 96-bit register_secret.
func (s *ClientService) ProvisionClient(req ProvisionRequest) (database.Client, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Client"
	}
	cycle, err := NormalizeTrafficCycle(req.TrafficResetCycle)
	if err != nil {
		return database.Client{}, err
	}
	rawEntries := append([]string(nil), req.AllowedIPs...)
	if strings.TrimSpace(req.AllowedIP) != "" {
		rawEntries = append(rawEntries, req.AllowedIP)
	}
	ips, err := NormalizeAllowedList(rawEntries)
	if err != nil {
		return database.Client{}, err
	}

	token, err := crypto.GenerateClientToken()
	if err != nil {
		return database.Client{}, err
	}
	regSecret, err := crypto.GenerateRegisterSecret()
	if err != nil {
		return database.Client{}, err
	}
	idHex, err := crypto.RandomHex(8)
	if err != nil {
		return database.Client{}, err
	}

	syncMode := strings.ToLower(strings.TrimSpace(req.SyncMode))
	if syncMode != "one_tap" {
		syncMode = "secret"
	}

	now := time.Now()
	var expiresAt time.Time
	if req.Days > 0 {
		expiresAt = now.AddDate(0, 0, req.Days)
	}
	var anchor time.Time
	if cycle != "" {
		anchor = now
	}

	c := database.Client{
		ID:                 idHex,
		UUID:               uuid.NewString(),
		Name:               name,
		Token:              token,
		AllowedIPs:         ips,
		TrafficLimitGB:     req.TrafficLimitGB,
		ExpiresAt:          expiresAt,
		CreatedAt:          now,
		Enabled:            true,
		Note:               strings.TrimSpace(req.Note),
		CustomPolicies:     append([]string(nil), req.CustomPolicies...),
		CustomRecords:      cleanCustomRecords(req.CustomRecords),
		RegisterSecret:     regSecret,
		SyncMode:           syncMode,
		TrafficResetCycle:  cycle,
		TrafficResetAnchor: anchor,
	}
	if err := s.db.SaveClient(c); err != nil {
		return database.Client{}, err
	}
	if err := s.ReloadCache(); err != nil {
		return database.Client{}, err
	}
	return c, nil
}

// SaveAndReload persists a modified client and refreshes in-memory indexes.
func (s *ClientService) SaveAndReload(c database.Client) error {
	c.CustomRecords = cleanCustomRecords(c.CustomRecords)
	if err := s.db.SaveClient(c); err != nil {
		return err
	}
	return s.ReloadCache()
}

// DeleteClient removes a subscriber and refreshes in-memory indexes.
func (s *ClientService) DeleteClient(id string) error {
	if err := s.db.DeleteClient(id); err != nil {
		return err
	}
	return s.ReloadCache()
}

// RegisterIP binds newIP to the subscriber identified by token.
// In "secret" mode, secret must constant-time match client.RegisterSecret.
// In "one_tap" mode, browser POST from the portal can rebind without the secret (still safe vs link previews because GET is read-only).
func (s *ClientService) RegisterIP(token, secret, newIP string) (database.Client, error) {
	c, err := s.LookupByToken(token)
	if err != nil {
		return database.Client{}, database.ErrClientNotFound
	}
	if c.SyncMode != "one_tap" {
		if subtle.ConstantTimeCompare([]byte(c.RegisterSecret), []byte(secret)) != 1 {
			return database.Client{}, ErrRegisterSecret
		}
	}
	view := s.ViewClient(*c, time.Now())
	if view.QuotaExceeded {
		return database.Client{}, database.ErrQuotaExceeded
	}
	normIP, err := NormalizeAllowedIP(newIP)
	if err != nil {
		return database.Client{}, err
	}

	mu := s.tokenBindLock(token)
	mu.Lock()
	defer mu.Unlock()

	updated, err := s.db.RegisterIPForClient(c.ID, normIP, time.Now())
	if err != nil {
		return database.Client{}, err
	}
	_ = s.ReloadCache()
	return updated, nil
}

// ResetTraffic zeroes a subscriber's consumed traffic counter in memory and BoltDB.
func (s *ClientService) ResetTraffic(id string) (database.Client, error) {
	c, err := s.db.GetClient(id)
	if err != nil {
		return database.Client{}, err
	}
	_ = s.traffic.take(id)
	c.TrafficUsedBytes = 0
	if err := s.db.SaveClient(*c); err != nil {
		return database.Client{}, err
	}
	_ = s.ReloadCache()
	return *c, nil
}

// RegenerateUUID rotates a subscriber's UUID.
func (s *ClientService) RegenerateUUID(id string) (database.Client, error) {
	c, err := s.db.GetClient(id)
	if err != nil {
		return database.Client{}, err
	}
	c.UUID = uuid.NewString()
	if err := s.db.SaveClient(*c); err != nil {
		return database.Client{}, err
	}
	_ = s.ReloadCache()
	return *c, nil
}

// RegenerateRegisterSecret issues a fresh 96-bit registration secret for a subscriber.
func (s *ClientService) RegenerateRegisterSecret(id string) (database.Client, error) {
	c, err := s.db.GetClient(id)
	if err != nil {
		return database.Client{}, err
	}
	sec, err := crypto.GenerateRegisterSecret()
	if err != nil {
		return database.Client{}, err
	}
	c.RegisterSecret = sec
	if err := s.db.SaveClient(*c); err != nil {
		return database.Client{}, err
	}
	_ = s.ReloadCache()
	return *c, nil
}

func (s *ClientService) tokenBindLock(token string) *sync.Mutex {
	s.bindMu.Lock()
	defer s.bindMu.Unlock()
	m, ok := s.bindLocks[token]
	if !ok {
		m = &sync.Mutex{}
		s.bindLocks[token] = m
	}
	return m
}

func cleanCustomRecords(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		nk := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(k)), ".")
		nv := strings.TrimSpace(v)
		if nk != "" && nv != "" {
			out[nk] = nv
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
