package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var ErrMasterKeyUnusable = errors.New("existing master key file is unreadable or corrupt; refusing to overwrite")

// LoadOrGenerateMasterKey reads an existing master key or atomically generates a new 32-byte key.
// Supported encodings on disk: raw 32 bytes, 64 hex chars, or base64 (std/url/raw).
func LoadOrGenerateMasterKey(path string) ([]byte, bool, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		key, parseErr := parseKeyMaterial(raw)
		if parseErr != nil {
			return nil, false, fmt.Errorf("%w (%s): %v", ErrMasterKeyUnusable, path, parseErr)
		}
		return key, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return nil, false, fmt.Errorf("create key directory: %w", mkErr)
		}
	}

	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, false, fmt.Errorf("generate master key: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadOrGenerateMasterKey(path)
		}
		return nil, false, err
	}
	_, writeErr := f.Write(key)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return nil, false, writeErr
	}
	if syncErr != nil {
		return nil, false, syncErr
	}
	if closeErr != nil {
		return nil, false, closeErr
	}
	return key, true, nil
}

// LoadMasterKey reads an existing key file without generating one.
func LoadMasterKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := parseKeyMaterial(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMasterKeyUnusable, err)
	}
	return key, nil
}

func parseKeyMaterial(raw []byte) ([]byte, error) {
	if len(raw) == KeySize {
		return append([]byte(nil), raw...), nil
	}
	trimmed := strings.TrimSpace(string(bytes.TrimRight(raw, "\x00")))
	if len(trimmed) == KeySize && len(raw) > KeySize {
		return []byte(trimmed), nil
	}
	if len(trimmed) == KeySize*2 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) == KeySize {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("unexpected master key format/length (%d bytes)", len(raw))
}
