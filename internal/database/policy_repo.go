package database

import (
	"encoding/json"

	bolt "go.etcd.io/bbolt"
)

// SavePolicy persists a policy override entry.
func (d *DB) SavePolicy(p Policy) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return d.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPolicies))
		return b.Put([]byte(p.Key), raw)
	})
}

// GetPolicy retrieves a policy by key.
func (d *DB) GetPolicy(key string) (*Policy, error) {
	var out Policy
	var found bool
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPolicies))
		if b == nil {
			return nil
		}
		val := b.Get([]byte(key))
		if val == nil {
			return nil
		}
		found = true
		return json.Unmarshal(val, &out)
	})
	if err != nil || !found {
		return nil, err
	}
	return &out, nil
}

// ListPolicies returns all stored policies (always non-nil).
func (d *DB) ListPolicies() ([]Policy, error) {
	out := []Policy{}
	err := d.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketPolicies))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var p Policy
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			out = append(out, p)
			return nil
		})
	})
	return out, err
}
