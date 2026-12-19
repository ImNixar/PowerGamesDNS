package service

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

var (
	ErrInvalidIP          = errors.New("invalid IP address or CIDR")
	ErrRegisterSecret     = errors.New("invalid registration secret")
	ErrInvalidClientInput = errors.New("invalid client configuration")
)

type cidrEntry struct {
	prefix netip.Prefix
	client *database.Client
}

// ProvisionRequest describes parameters for creating a subscriber account.
type ProvisionRequest struct {
	Name              string
	Days              int
	ExpiresAt         *time.Time
	AllowedIP         string
	AllowedIPs        []string
	Enabled           *bool
	TrafficLimitGB    float64
	TrafficResetCycle string
	PolicyMode        string
	PolicyOverrides   map[string]bool
	CustomPolicies    []string
	CustomProxied     []string
	CustomDirect      []string
	CustomBlocked     []string
	CustomRecords     map[string]string
	Note              string
	SyncMode          string // "secret" or "one_tap"
}

// UpdateClientRequest describes partial or full modifications to every configurable subscriber setting.
type UpdateClientRequest struct {
	Name              *string
	UUID              *string
	Enabled           *bool
	AllowedIP         *string
	AllowedIPs        *[]string
	Days              *int
	DaysToAdd         *int
	ExpiresAt         *time.Time
	Lifetime          *bool
	TrafficLimitGB    *float64
	TrafficResetCycle *string
	PolicyMode        *string
	PolicyOverrides   *map[string]bool
	CustomPolicies    *[]string
	CustomProxied     *[]string
	CustomDirect      *[]string
	CustomBlocked     *[]string
	CustomRecords     *map[string]string
	Note              *string
	SyncMode          *string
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
	if req.Days < 0 || req.TrafficLimitGB < 0 {
		return database.Client{}, fmt.Errorf("%w: days and traffic_limit_gb must be >= 0", ErrInvalidClientInput)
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
	polMode, polList, polOverrides, err := NormalizePolicyConfig(req.PolicyMode, req.CustomPolicies, req.PolicyOverrides)
	if err != nil {
		return database.Client{}, err
	}
	syncMode, err := normalizeSyncModeInput(req.SyncMode, true)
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

	now := time.Now()
	var expiresAt time.Time
	if req.ExpiresAt != nil {
		expiresAt = *req.ExpiresAt
	} else if req.Days > 0 {
		expiresAt = now.AddDate(0, 0, req.Days)
	}
	var anchor time.Time
	if cycle != "" {
		anchor = now
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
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
		Enabled:            enabled,
		Note:               strings.TrimSpace(req.Note),
		PolicyMode:         polMode,
		PolicyOverrides:    polOverrides,
		CustomPolicies:     polList,
		CustomProxied:      cleanDomainPatterns(req.CustomProxied),
		CustomDirect:       cleanDomainPatterns(req.CustomDirect),
		CustomBlocked:      cleanDomainPatterns(req.CustomBlocked),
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

// UpdateClient applies validated edits across all subscriber settings and reloads ACL indexes.
func (s *ClientService) UpdateClient(id string, req UpdateClientRequest) (database.Client, error) {
	c, err := s.db.GetClient(id)
	if err != nil {
		return database.Client{}, err
	}

	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		c.Name = strings.TrimSpace(*req.Name)
	}
	if req.UUID != nil && strings.TrimSpace(*req.UUID) != "" {
		c.UUID = strings.TrimSpace(*req.UUID)
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.AllowedIPs != nil || req.AllowedIP != nil {
		var combined []string
		if req.AllowedIPs != nil {
			combined = append(combined, *req.AllowedIPs...)
		} else {
			combined = append(combined, c.AllowedIPs...)
		}
		if req.AllowedIP != nil && strings.TrimSpace(*req.AllowedIP) != "" {
			combined = append(combined, *req.AllowedIP)
		}
		norm, nErr := NormalizeAllowedList(combined)
		if nErr != nil {
			return database.Client{}, nErr
		}
		c.AllowedIPs = norm
	}
	if req.TrafficLimitGB != nil {
		if *req.TrafficLimitGB < 0 {
			return database.Client{}, fmt.Errorf("%w: traffic_limit_gb must be >= 0", ErrInvalidClientInput)
		}
		c.TrafficLimitGB = *req.TrafficLimitGB
	}
	if req.TrafficResetCycle != nil {
		cyc, cycErr := NormalizeTrafficCycle(*req.TrafficResetCycle)
		if cycErr != nil {
			return database.Client{}, cycErr
		}
		c.TrafficResetCycle = cyc
		if cyc != "" && c.TrafficResetAnchor.IsZero() {
			c.TrafficResetAnchor = time.Now()
		} else if cyc == "" {
			c.TrafficResetAnchor = time.Time{}
		}
	}
	if req.Lifetime != nil && *req.Lifetime {
		c.ExpiresAt = time.Time{}
	} else if req.ExpiresAt != nil {
		c.ExpiresAt = *req.ExpiresAt
	} else if req.Days != nil {
		if *req.Days < 0 {
			return database.Client{}, fmt.Errorf("%w: days must be >= 0", ErrInvalidClientInput)
		}
		if *req.Days == 0 {
			c.ExpiresAt = time.Time{}
		} else {
			c.ExpiresAt = time.Now().AddDate(0, 0, *req.Days)
		}
	} else if req.DaysToAdd != nil && *req.DaysToAdd > 0 {
		base := time.Now()
		if c.ExpiresAt.After(base) {
			base = c.ExpiresAt
		}
		c.ExpiresAt = base.AddDate(0, 0, *req.DaysToAdd)
	}

	nextMode := c.PolicyMode
	if req.PolicyMode != nil {
		nextMode = *req.PolicyMode
	}
	nextPols := c.CustomPolicies
	if req.CustomPolicies != nil {
		nextPols = *req.CustomPolicies
	}
	nextOverrides := c.PolicyOverrides
	if req.PolicyOverrides != nil {
		nextOverrides = *req.PolicyOverrides
	}
	polMode, polList, polOverrides, polErr := NormalizePolicyConfig(nextMode, nextPols, nextOverrides)
	if polErr != nil {
		return database.Client{}, polErr
	}
	c.PolicyMode = polMode
	c.CustomPolicies = polList
	c.PolicyOverrides = polOverrides

	if req.CustomProxied != nil {
		c.CustomProxied = cleanDomainPatterns(*req.CustomProxied)
	}
	if req.CustomDirect != nil {
		c.CustomDirect = cleanDomainPatterns(*req.CustomDirect)
	}
	if req.CustomBlocked != nil {
		c.CustomBlocked = cleanDomainPatterns(*req.CustomBlocked)
	}
	if req.CustomRecords != nil {
		c.CustomRecords = cleanCustomRecords(*req.CustomRecords)
	}
	if req.Note != nil {
		c.Note = strings.TrimSpace(*req.Note)
	}
	if req.SyncMode != nil {
		sm, sErr := normalizeSyncModeInput(*req.SyncMode, false)
		if sErr != nil {
			return database.Client{}, sErr
		}
		c.SyncMode = sm
	}

	if err := s.SaveAndReload(*c); err != nil {
		return database.Client{}, err
	}
	return *c, nil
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
	_ = s.traffic.takeSplit(id)
	c.TrafficUsedBytes = 0
	c.TrafficDownBytes = 0
	c.TrafficUpBytes = 0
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

// NormalizePolicyConfig validates policy mode, allowlist keys, and per-preset overrides.
func NormalizePolicyConfig(rawMode string, rawPolicies []string, rawOverrides map[string]bool) (mode string, policies []string, overrides map[string]bool, err error) {
	mode = strings.ToLower(strings.TrimSpace(rawMode))
	switch mode {
	case "":
		if len(rawPolicies) > 0 {
			mode = "only"
		} else {
			mode = "inherit"
		}
	case "inherit", "only":
	default:
		return "", nil, nil, fmt.Errorf("%w: policy_mode must be 'inherit' or 'only'", ErrInvalidClientInput)
	}

	if len(rawPolicies) > 0 {
		seen := make(map[string]struct{}, len(rawPolicies))
		for _, p := range rawPolicies {
			key, _, ok := matcher.NormalizePolicyKey(p)
			if !ok {
				return "", nil, nil, fmt.Errorf("%w: unknown policy preset %q", ErrInvalidClientInput, p)
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			policies = append(policies, key)
		}
	}
	if len(rawOverrides) > 0 {
		overrides = make(map[string]bool, len(rawOverrides))
		for k, v := range rawOverrides {
			key, _, ok := matcher.NormalizePolicyKey(k)
			if !ok {
				return "", nil, nil, fmt.Errorf("%w: unknown policy preset %q in policy_overrides", ErrInvalidClientInput, k)
			}
			overrides[key] = v
		}
	}
	return mode, policies, overrides, nil
}

func cleanDomainPatterns(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		wild := strings.HasPrefix(s, "*.")
		if wild {
			s = strings.TrimPrefix(s, "*.")
		}
		s = matcher.NormalizeQueryDomain(s)
		if s == "" {
			continue
		}
		if wild {
			s = "*." + s
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeSyncModeInput(raw string, allowEmpty bool) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" && allowEmpty {
		return "secret", nil
	}
	switch s {
	case "secret", "one_tap":
		return s, nil
	default:
		return "", fmt.Errorf("%w: sync_mode must be 'secret' or 'one_tap'", ErrInvalidClientInput)
	}
}
