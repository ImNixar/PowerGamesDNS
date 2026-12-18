package database

import (
	"encoding/json"
	"fmt"
	"strings"

	bolt "go.etcd.io/bbolt"
)

const settingEnvelopePrefix = "pgdns:enc:v1:"

var authoritativeSettingTargets = map[string]func() any{
	"server":       func() any { return &ServerSettings{} },
	"dns":          func() any { return &DNSSettings{} },
	"sniproxy":     func() any { return &SNIProxySettings{} },
	"tls":          func() any { return &TLSSettings{} },
	"subscription": func() any { return &SubscriptionSettings{} },
	"auth":         func() any { return &AuthSettings{} },
	"access":       func() any { return &AccessConfig{} },
	"rules":        func() any { return &RuleSettings{} },
}

func (d *DB) encodeSetting(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	enc, err := d.cipher.EncryptString(string(raw))
	if err != nil {
		return nil, err
	}
	return []byte(settingEnvelopePrefix + enc), nil
}

func (d *DB) decodeSetting(val []byte, target any) error {
	s := string(val)
	if strings.HasPrefix(s, settingEnvelopePrefix) {
		plain, err := d.cipher.DecryptString(strings.TrimPrefix(s, settingEnvelopePrefix))
		if err != nil {
			return err
		}
		return json.Unmarshal([]byte(plain), target)
	}
	return json.Unmarshal(val, target)
}

// SetSetting encrypts and stores a named setting in BoltDB.
func (d *DB) SetSetting(key string, val any) error {
	payload, err := d.encodeSetting(val)
	if err != nil {
		return err
	}
	return d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		return b.Put([]byte(key), payload)
	})
}

// GetSetting loads and decrypts a named setting into target. Returns found=false if missing.
func (d *DB) GetSetting(key string, target any) (bool, error) {
	var found bool
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		if b == nil {
			return nil
		}
		raw := b.Get([]byte(key))
		if raw == nil {
			return nil
		}
		found = true
		return d.decodeSetting(raw, target)
	})
	return found, err
}

// SettingExists checks if a key exists in settings while preserving BoltDB errors.
func (d *DB) SettingExists(key string) (bool, error) {
	var exists bool
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		if b == nil {
			return nil
		}
		exists = b.Get([]byte(key)) != nil
		return nil
	})
	return exists, err
}

// HasSetting checks whether a setting key exists (collapses errors to false).
func (d *DB) HasSetting(key string) bool {
	ok, err := d.SettingExists(key)
	return err == nil && ok
}

// ValidateSettings verifies every stored setting decrypts and decodes into its known schema.
func (d *DB) ValidateSettings() error {
	return d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			key := string(k)
			if key == "allow_all" {
				var bval bool
				return d.decodeSetting(v, &bval)
			}
			if factory, ok := authoritativeSettingTargets[key]; ok {
				if err := d.decodeSetting(v, factory()); err != nil {
					return fmt.Errorf("corrupt setting %q: %w", key, err)
				}
				return nil
			}
			var generic any
			if err := d.decodeSetting(v, &generic); err != nil {
				return fmt.Errorf("corrupt setting %q: %w", key, err)
			}
			return nil
		})
	})
}

func (d *DB) encryptLegacySettings() (int, error) {
	type upgrade struct {
		key string
		val []byte
	}
	var pending []upgrade
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if strings.HasPrefix(string(v), settingEnvelopePrefix) {
				return nil
			}
			var generic any
			if err := json.Unmarshal(v, &generic); err != nil {
				return err
			}
			enc, err := d.encodeSetting(generic)
			if err != nil {
				return err
			}
			pending = append(pending, upgrade{key: string(k), val: enc})
			return nil
		})
	})
	if err != nil || len(pending) == 0 {
		return 0, err
	}
	err = d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketSettings))
		for _, item := range pending {
			if err := b.Put([]byte(item.key), item.val); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(pending), nil
}
