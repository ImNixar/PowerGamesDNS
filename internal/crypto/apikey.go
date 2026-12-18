package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
)

const (
	APIKeyPrefix  = "pgdns_live_"
	SessionPrefix = "pgdns_sess_"
)

// RandomHex returns n random bytes encoded as 2*n lowercase hex characters.
func RandomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("rand read: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// GenerateAPIKey creates a new REST API master key ("pgdns_live_" + 32 hex).
func GenerateAPIKey() (string, error) {
	h, err := RandomHex(16)
	if err != nil {
		return "", err
	}
	return APIKeyPrefix + h, nil
}

// GenerateSessionToken creates a 256-bit dashboard session token.
func GenerateSessionToken() (string, error) {
	h, err := RandomHex(32)
	if err != nil {
		return "", err
	}
	return SessionPrefix + h, nil
}

// GenerateAdminPath creates a 16-hex-character (64-bit) hidden admin namespace.
func GenerateAdminPath() (string, error) {
	return RandomHex(8)
}

// GenerateClientToken creates a 256-bit (64-hex) subscriber portal token.
func GenerateClientToken() (string, error) {
	return RandomHex(32)
}

// GenerateRegisterSecret creates a 96-bit (24-hex) IP registration secret.
func GenerateRegisterSecret() (string, error) {
	return RandomHex(12)
}
