package database

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
)

const (
	bucketClients  = "clients"
	bucketPolicies = "policies"
	bucketSettings = "settings"

	boltOpenTimeout = 5 * time.Second
)

var (
	bucketsActive = []string{bucketClients, bucketPolicies, bucketSettings}

	ErrDatabaseNotFound = errors.New("database file does not exist")
	ErrDatabaseExists   = errors.New("database file already exists")
)

// DB wraps BoltDB with AES-256-GCM field/setting encryption.
type DB struct {
	bolt   *bolt.DB
	cipher *crypto.Cipher
	path   string
	mu     sync.RWMutex
}

// OpenExisting opens an existing BoltDB file, validates integrity, and migrates any legacy cleartext records.
func OpenExisting(path string, c *crypto.Cipher) (*DB, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrDatabaseNotFound, path)
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("database path %s is not a regular file", path)
	}
	return openBolt(path, c, false)
}

// Create initializes a brand-new BoltDB database, failing if path already exists.
func Create(path string, c *crypto.Cipher) (*DB, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrDatabaseExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return openBolt(path, c, false)
}

// OpenForInspection opens an existing BoltDB in read-only mode without mutating pages.
func OpenForInspection(path string, c *crypto.Cipher) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return openBolt(path, c, true)
}

// Open opens or creates a BoltDB database (primarily for tests/tools).
func Open(path string, c *crypto.Cipher) (*DB, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return openBolt(path, c, false)
}

func openBolt(path string, c *crypto.Cipher, readOnly bool) (*DB, error) {
	if c == nil {
		return nil, errors.New("database cipher cannot be nil")
	}
	opts := &bolt.Options{
		Timeout:  boltOpenTimeout,
		ReadOnly: readOnly,
	}
	b, err := bolt.Open(path, 0o600, opts)
	if err != nil {
		return nil, err
	}

	d := &DB{bolt: b, cipher: c, path: path}
	if !readOnly {
		if err := d.ensureBuckets(); err != nil {
			_ = b.Close()
			return nil, err
		}
	}

	if err := d.ValidateStoredState(); err != nil {
		_ = b.Close()
		return nil, err
	}

	if !readOnly {
		converted, err := d.migrateLegacyPlaintext()
		if err != nil {
			_ = b.Close()
			return nil, err
		}
		if converted > 0 {
			if err := d.compactDatabase(); err != nil {
				_ = b.Close()
				return nil, fmt.Errorf("compact after migration: %w", err)
			}
		}
	}
	return d, nil
}

func (d *DB) ensureBuckets() error {
	return d.bolt.Update(func(tx *bolt.Tx) error {
		for _, name := range bucketsActive {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ValidateStoredState verifies every setting and client decrypts cleanly with the active master key.
func (d *DB) ValidateStoredState() error {
	if err := d.ValidateSettings(); err != nil {
		return err
	}
	return d.ValidateClients()
}

func (d *DB) migrateLegacyPlaintext() (int, error) {
	n1, err := d.encryptLegacySettings()
	if err != nil {
		return 0, err
	}
	n2, err := d.encryptLegacyClientTokens()
	if err != nil {
		return 0, err
	}
	return n1 + n2, nil
}

func (d *DB) compactDatabase() error {
	tmpPath := d.path + ".compacting"
	_ = os.Remove(tmpPath)

	dst, err := bolt.Open(tmpPath, 0o600, &bolt.Options{Timeout: boltOpenTimeout})
	if err != nil {
		return err
	}
	if err := bolt.Compact(dst, d.bolt, 0); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	oldCounts, err := d.bucketCounts()
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	_ = d.bolt.Close()
	if err := os.Rename(tmpPath, d.path); err != nil {
		return err
	}
	reopened, err := bolt.Open(d.path, 0o600, &bolt.Options{Timeout: boltOpenTimeout})
	if err != nil {
		return err
	}
	d.bolt = reopened
	newCounts, err := d.bucketCounts()
	if err != nil {
		return err
	}
	for _, bkt := range bucketsActive {
		if oldCounts[bkt] != newCounts[bkt] {
			return fmt.Errorf("compaction bucket %s count mismatch (%d != %d)", bkt, oldCounts[bkt], newCounts[bkt])
		}
	}
	return d.ValidateStoredState()
}

func (d *DB) bucketCounts() (map[string]int, error) {
	counts := make(map[string]int, len(bucketsActive))
	err := d.bolt.View(func(tx *bolt.Tx) error {
		for _, name := range bucketsActive {
			if b := tx.Bucket([]byte(name)); b != nil {
				counts[name] = b.Stats().KeyN
			}
		}
		return nil
	})
	return counts, err
}

// Path returns the underlying BoltDB filesystem path.
func (d *DB) Path() string {
	return d.path
}

// Cipher returns the DB's AES-256-GCM cipher.
func (d *DB) Cipher() *crypto.Cipher {
	return d.cipher
}

// Close closes the underlying BoltDB handle.
func (d *DB) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bolt != nil {
		err := d.bolt.Close()
		d.bolt = nil
		return err
	}
	return nil
}

// SnapshotBytes exports a consistent read-only snapshot of the BoltDB file.
func (d *DB) SnapshotBytes() ([]byte, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var buf []byte
	err := d.bolt.View(func(tx *bolt.Tx) error {
		tmp := make([]byte, 0, tx.Size())
		w := &sliceWriter{buf: tmp}
		if _, err := tx.WriteTo(w); err != nil {
			return err
		}
		buf = w.buf
		return nil
	})
	return buf, err
}

type sliceWriter struct {
	buf []byte
}

func (s *sliceWriter) Write(p []byte) (int, error) {
	s.buf = append(s.buf, p...)
	return len(p), nil
}
