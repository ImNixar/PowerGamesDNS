package database

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	ErrClientNotFound      = errors.New("client not found")
	ErrClientExpired       = errors.New("client subscription expired")
	ErrClientSuspended     = errors.New("client account is suspended")
	ErrQuotaExceeded       = errors.New("client traffic quota exceeded")
	ErrDuplicateIPConflict = errors.New("ip address already registered to another client")
)

const (
	lastSeenWriteInterval = time.Minute
	bytesPerGB            = float64(1 << 30)
)

type encClient struct {
	ID                 string            `json:"id"`
	UUID               string            `json:"uuid"`
	NameEnc            string            `json:"name_enc,omitempty"`
	TokenEnc           string            `json:"token_enc,omitempty"`
	TokenMAC           string            `json:"token_mac,omitempty"`
	AllowedIPEnc       []string          `json:"allowed_ip_enc,omitempty"`
	RegisterSecretEnc  string            `json:"register_secret_enc,omitempty"`
	Name               string            `json:"name,omitempty"`        // legacy fallback
	Token              string            `json:"token,omitempty"`       // legacy fallback
	AllowedIPs         []string          `json:"allowed_ips,omitempty"` // legacy fallback
	TrafficLimitGB     float64           `json:"traffic_limit_gb"`
	TrafficUsedBytes   uint64            `json:"traffic_used_bytes"`
	TrafficDownBytes   uint64            `json:"traffic_down_bytes,omitempty"`
	TrafficUpBytes     uint64            `json:"traffic_up_bytes,omitempty"`
	ExpiresAt          time.Time         `json:"expires_at"`
	CreatedAt          time.Time         `json:"created_at"`
	LastSeen           time.Time         `json:"last_seen"`
	TotalQueries       uint64            `json:"total_queries"`
	Enabled            bool              `json:"enabled"`
	Note               string            `json:"note"`
	PolicyMode         string            `json:"policy_mode,omitempty"`
	PolicyOverrides    map[string]bool   `json:"policy_overrides,omitempty"`
	CustomPolicies     []string          `json:"custom_policies,omitempty"`
	CustomProxied      []string          `json:"custom_proxied,omitempty"`
	CustomDirect       []string          `json:"custom_direct,omitempty"`
	CustomBlocked      []string          `json:"custom_blocked,omitempty"`
	CustomRecords      map[string]string `json:"custom_records,omitempty"`
	SyncMode           string            `json:"sync_mode,omitempty"`
	TrafficResetCycle  string            `json:"traffic_reset_cycle,omitempty"`
	TrafficResetAnchor time.Time         `json:"traffic_reset_anchor,omitempty"`
	TrafficResetCount  int               `json:"traffic_reset_count,omitempty"`
	TrafficPrevCycle   uint64            `json:"traffic_prev_cycle_bytes,omitempty"`
}

func (d *DB) sealClient(c Client) ([]byte, error) {
	nameEnc, err := d.cipher.EncryptString(c.Name)
	if err != nil {
		return nil, err
	}
	tokenEnc, err := d.cipher.EncryptString(c.Token)
	if err != nil {
		return nil, err
	}
	regEnc, err := d.cipher.EncryptString(c.RegisterSecret)
	if err != nil {
		return nil, err
	}
	var ipsEnc []string
	for _, ip := range c.AllowedIPs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		enc, err := d.cipher.EncryptString(ip)
		if err != nil {
			return nil, err
		}
		ipsEnc = append(ipsEnc, enc)
	}
	ec := encClient{
		ID:                 c.ID,
		UUID:               c.UUID,
		NameEnc:            nameEnc,
		TokenEnc:           tokenEnc,
		TokenMAC:           d.cipher.BlindIndex(c.Token),
		AllowedIPEnc:       ipsEnc,
		RegisterSecretEnc:  regEnc,
		TrafficLimitGB:     c.TrafficLimitGB,
		TrafficUsedBytes:   c.TrafficUsedBytes,
		TrafficDownBytes:   c.TrafficDownBytes,
		TrafficUpBytes:     c.TrafficUpBytes,
		ExpiresAt:          c.ExpiresAt,
		CreatedAt:          c.CreatedAt,
		LastSeen:           c.LastSeen,
		TotalQueries:       c.TotalQueries,
		Enabled:            c.Enabled,
		Note:               c.Note,
		PolicyMode:         c.PolicyMode,
		PolicyOverrides:    copyBoolMap(c.PolicyOverrides),
		CustomPolicies:     append([]string(nil), c.CustomPolicies...),
		CustomProxied:      append([]string(nil), c.CustomProxied...),
		CustomDirect:       append([]string(nil), c.CustomDirect...),
		CustomBlocked:      append([]string(nil), c.CustomBlocked...),
		CustomRecords:      copyStringMap(c.CustomRecords),
		SyncMode:           c.SyncMode,
		TrafficResetCycle:  c.TrafficResetCycle,
		TrafficResetAnchor: c.TrafficResetAnchor,
		TrafficResetCount:  c.TrafficResetCount,
		TrafficPrevCycle:   c.TrafficPrevCycle,
	}
	return json.Marshal(ec)
}

func (d *DB) openClient(raw []byte) (Client, bool, error) {
	var ec encClient
	if err := json.Unmarshal(raw, &ec); err != nil {
		return Client{}, false, err
	}
	legacy := false
	name := ec.Name
	if ec.NameEnc != "" {
		dec, err := d.cipher.DecryptString(ec.NameEnc)
		if err != nil {
			return Client{}, false, fmt.Errorf("decrypt client %s name: %w", ec.ID, err)
		}
		name = dec
	} else if name != "" {
		legacy = true
	}

	token := ec.Token
	if ec.TokenEnc != "" {
		dec, err := d.cipher.DecryptString(ec.TokenEnc)
		if err != nil {
			return Client{}, false, fmt.Errorf("decrypt client %s token: %w", ec.ID, err)
		}
		token = dec
	} else if token != "" {
		legacy = true
	}

	if ec.TokenMAC != "" {
		expected := d.cipher.BlindIndex(token)
		if subtle.ConstantTimeCompare([]byte(ec.TokenMAC), []byte(expected)) != 1 {
			return Client{}, false, fmt.Errorf("client %s token MAC mismatch", ec.ID)
		}
	} else if token != "" {
		legacy = true
	}

	regSecret := ""
	if ec.RegisterSecretEnc != "" {
		dec, err := d.cipher.DecryptString(ec.RegisterSecretEnc)
		if err != nil {
			return Client{}, false, fmt.Errorf("decrypt client %s register_secret: %w", ec.ID, err)
		}
		regSecret = dec
	}

	var ips []string
	if len(ec.AllowedIPEnc) > 0 {
		ips = make([]string, 0, len(ec.AllowedIPEnc))
		for _, item := range ec.AllowedIPEnc {
			dec, err := d.cipher.DecryptString(item)
			if err != nil {
				return Client{}, false, fmt.Errorf("decrypt client %s ip: %w", ec.ID, err)
			}
			ips = append(ips, dec)
		}
	} else if len(ec.AllowedIPs) > 0 {
		ips = append([]string(nil), ec.AllowedIPs...)
		legacy = true
	}

	return Client{
		ID:                 ec.ID,
		UUID:               ec.UUID,
		Name:               name,
		Token:              token,
		AllowedIPs:         ips,
		TrafficLimitGB:     ec.TrafficLimitGB,
		TrafficUsedBytes:   ec.TrafficUsedBytes,
		TrafficDownBytes:   ec.TrafficDownBytes,
		TrafficUpBytes:     ec.TrafficUpBytes,
		ExpiresAt:          ec.ExpiresAt,
		CreatedAt:          ec.CreatedAt,
		LastSeen:           ec.LastSeen,
		TotalQueries:       ec.TotalQueries,
		Enabled:            ec.Enabled,
		Note:               ec.Note,
		PolicyMode:         ec.PolicyMode,
		PolicyOverrides:    copyBoolMap(ec.PolicyOverrides),
		CustomPolicies:     append([]string(nil), ec.CustomPolicies...),
		CustomProxied:      append([]string(nil), ec.CustomProxied...),
		CustomDirect:       append([]string(nil), ec.CustomDirect...),
		CustomBlocked:      append([]string(nil), ec.CustomBlocked...),
		CustomRecords:      copyStringMap(ec.CustomRecords),
		RegisterSecret:     regSecret,
		SyncMode:           ec.SyncMode,
		TrafficResetCycle:  ec.TrafficResetCycle,
		TrafficResetAnchor: ec.TrafficResetAnchor,
		TrafficResetCount:  ec.TrafficResetCount,
		TrafficPrevCycle:   ec.TrafficPrevCycle,
	}, legacy, nil
}

// ValidateClients ensures every client record matches its bucket key and decrypts cleanly.
func (d *DB) ValidateClients() error {
	return d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			c, _, err := d.openClient(v)
			if err != nil {
				return err
			}
			if c.ID != string(k) {
				return fmt.Errorf("client record key mismatch: key=%q id=%q", string(k), c.ID)
			}
			return nil
		})
	})
}

func (d *DB) encryptLegacyClientTokens() (int, error) {
	type item struct {
		id  string
		raw []byte
	}
	var upgrades []item
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			c, legacy, err := d.openClient(v)
			if err != nil {
				return err
			}
			if !legacy {
				return nil
			}
			sealed, err := d.sealClient(c)
			if err != nil {
				return err
			}
			upgrades = append(upgrades, item{id: c.ID, raw: sealed})
			return nil
		})
	})
	if err != nil || len(upgrades) == 0 {
		return 0, err
	}
	err = d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		for _, u := range upgrades {
			if err := b.Put([]byte(u.id), u.raw); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(upgrades), nil
}

// SaveClient persists or updates a Client record.
func (d *DB) SaveClient(c Client) error {
	raw, err := d.sealClient(c)
	if err != nil {
		return err
	}
	return d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		return b.Put([]byte(c.ID), raw)
	})
}

// GetClient retrieves a single client by ID.
func (d *DB) GetClient(id string) (*Client, error) {
	var out Client
	var found bool
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return nil
		}
		v := b.Get([]byte(id))
		if v == nil {
			return nil
		}
		c, _, err := d.openClient(v)
		if err != nil {
			return err
		}
		out = c
		found = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrClientNotFound
	}
	return &out, nil
}

// ListClients returns all stored clients (always non-nil).
func (d *DB) ListClients() ([]Client, error) {
	out := []Client{}
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			c, _, err := d.openClient(v)
			if err != nil {
				return err
			}
			out = append(out, c)
			return nil
		})
	})
	return out, err
}

// DeleteClient removes a client by ID, returning ErrClientNotFound if absent.
func (d *DB) DeleteClient(id string) error {
	return d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil || b.Get([]byte(id)) == nil {
			return ErrClientNotFound
		}
		return b.Delete([]byte(id))
	})
}

// FindClientByToken looks up a client via TokenMAC without decrypting non-matching rows.
func (d *DB) FindClientByToken(token string) (*Client, error) {
	if token == "" {
		return nil, ErrClientNotFound
	}
	targetMAC := d.cipher.BlindIndex(token)
	var matched *Client
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var ec encClient
			if err := json.Unmarshal(v, &ec); err != nil {
				return err
			}
			if ec.TokenMAC != "" {
				if subtle.ConstantTimeCompare([]byte(ec.TokenMAC), []byte(targetMAC)) == 1 {
					dec, _, err := d.openClient(v)
					if err != nil {
						return err
					}
					if subtle.ConstantTimeCompare([]byte(dec.Token), []byte(token)) == 1 {
						matched = &dec
						return nil
					}
				}
			} else if ec.Token != "" && subtle.ConstantTimeCompare([]byte(ec.Token), []byte(token)) == 1 {
				dec, _, err := d.openClient(v)
				if err != nil {
					return err
				}
				matched = &dec
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if matched == nil {
		return nil, ErrClientNotFound
	}
	return matched, nil
}

// RegisterIPForClient atomically validates account eligibility, uniqueness, and binds newIP.
// If preserveExtra is false (default single-primary bind on portal sync), replaces primary slot or keeps CIDRs if configured;
// in PowerGamesDNS, if the client already has CIDRs, it prepends/updates the dynamic single IP without wiping static CIDRs!
func (d *DB) RegisterIPForClient(clientID, newIP string, now time.Time) (Client, error) {
	var updated Client
	err := d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			return ErrClientNotFound
		}
		raw := b.Get([]byte(clientID))
		if raw == nil {
			return ErrClientNotFound
		}
		c, _, err := d.openClient(raw)
		if err != nil {
			return err
		}
		if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			c.Enabled = false
			if sealed, sErr := d.sealClient(c); sErr == nil {
				_ = b.Put([]byte(c.ID), sealed)
			}
			return ErrClientExpired
		}
		if !c.Enabled {
			return ErrClientSuspended
		}
		if c.TrafficLimitGB > 0 && float64(c.TrafficUsedBytes) >= c.TrafficLimitGB*bytesPerGB {
			return ErrQuotaExceeded
		}

		// Ensure no other active client owns this exact IP.
		var conflictOwner string
		if scanErr := b.ForEach(func(_, v []byte) error {
			other, _, oErr := d.openClient(v)
			if oErr != nil || other.ID == c.ID {
				return nil
			}
			for _, existing := range other.AllowedIPs {
				if ipMatchesEntry(newIP, existing) {
					conflictOwner = other.ID
					return errors.New("stop")
				}
			}
			return nil
		}); scanErr != nil && conflictOwner != "" {
			return ErrDuplicateIPConflict
		}

		// Preserve any explicit CIDR blocks on this client, replacing non-CIDR dynamic IPs with [newIP].
		alreadyBound := false
		var nextIPs []string
		nextIPs = append(nextIPs, newIP)
		for _, entry := range c.AllowedIPs {
			if entry == newIP {
				alreadyBound = true
				continue
			}
			if strings.Contains(entry, "/") {
				nextIPs = append(nextIPs, entry)
			}
		}

		if alreadyBound && !c.LastSeen.IsZero() && now.Sub(c.LastSeen) < lastSeenWriteInterval {
			updated = c
			return nil
		}

		c.AllowedIPs = nextIPs
		c.LastSeen = now
		sealed, err := d.sealClient(c)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(c.ID), sealed); err != nil {
			return err
		}
		updated = c
		return nil
	})
	return updated, err
}

func ipMatchesEntry(ipStr, entry string) bool {
	if ipStr == entry {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if strings.Contains(entry, "/") {
		pfx, err := netip.ParsePrefix(entry)
		return err == nil && pfx.Contains(addr)
	}
	other, err := netip.ParseAddr(entry)
	return err == nil && other.Unmap() == addr
}

// TrafficDelta carries combined and directional traffic increments for a subscriber.
type TrafficDelta struct {
	Total uint64
	Down  uint64
	Up    uint64
}

// AddClientTraffic commits accumulated per-client traffic deltas in a single BoltDB transaction.
// Returns any deltas whose client ID was missing or could not be updated.
func (d *DB) AddClientTraffic(deltas map[string]uint64) (map[string]uint64, error) {
	if len(deltas) == 0 {
		return nil, nil
	}
	split := make(map[string]TrafficDelta, len(deltas))
	for k, v := range deltas {
		split[k] = TrafficDelta{Total: v}
	}
	unappliedSplit, err := d.AddClientTrafficSplit(split)
	if len(unappliedSplit) == 0 {
		return nil, err
	}
	unapplied := make(map[string]uint64, len(unappliedSplit))
	for k, v := range unappliedSplit {
		unapplied[k] = v.Total
	}
	return unapplied, err
}

// AddClientTrafficSplit commits combined and directional (download/upload) traffic deltas in a single BoltDB transaction.
// Returns any deltas whose client ID could not be updated.
func (d *DB) AddClientTrafficSplit(deltas map[string]TrafficDelta) (map[string]TrafficDelta, error) {
	if len(deltas) == 0 {
		return nil, nil
	}
	unapplied := make(map[string]TrafficDelta)
	err := d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketClients))
		if b == nil {
			for k, v := range deltas {
				unapplied[k] = v
			}
			return nil
		}
		for id, add := range deltas {
			if add.Total == 0 && add.Down == 0 && add.Up == 0 {
				continue
			}
			raw := b.Get([]byte(id))
			if raw == nil {
				continue // deleted client: drop delta intentionally
			}
			c, _, err := d.openClient(raw)
			if err != nil {
				unapplied[id] = add
				continue
			}
			totalAdd := add.Total
			if totalAdd == 0 {
				totalAdd = add.Down + add.Up
			}
			c.TrafficUsedBytes += totalAdd
			c.TrafficDownBytes += add.Down
			c.TrafficUpBytes += add.Up
			sealed, err := d.sealClient(c)
			if err != nil {
				unapplied[id] = add
				continue
			}
			if err := b.Put([]byte(id), sealed); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return deltas, err
	}
	return unapplied, nil
}

func copyStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func copyBoolMap(src map[string]bool) map[string]bool {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]bool, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
