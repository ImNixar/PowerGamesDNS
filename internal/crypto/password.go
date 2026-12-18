package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/pbkdf2"
)

const (
	DefaultPBKDF2Iterations = 600_000
	MinPasswordLength       = 10
	saltBytes               = 16
	hashBytes               = 32
	maxPasswordLength       = 256
	maxAcceptedCost         = 20 * DefaultPBKDF2Iterations
	verifierPrefix          = "pbkdf2-sha256$"
)

var commonPasswords = map[string]struct{}{
	"password": {}, "1234567890": {}, "qwerty1234": {}, "admin12345": {},
	"letmein123": {}, "welcome123": {}, "hyperdns123": {}, "powergames": {},
	"changeme12": {}, "passw0rd12": {}, "abc1234567": {}, "1111111111": {},
}

// HashPassword produces a PBKDF2-HMAC-SHA256 verifier string.
func HashPassword(password string) (string, error) {
	if len(password) == 0 || len(password) > maxPasswordLength {
		return "", errors.New("password length out of bounds")
	}
	salt := make([]byte, saltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	dk := pbkdf2.Key([]byte(password), salt, DefaultPBKDF2Iterations, hashBytes, sha256.New)
	return fmt.Sprintf("%s%d$%s$%s",
		verifierPrefix,
		DefaultPBKDF2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies plaintext against a PBKDF2 verifier (or legacy plaintext fallback).
func VerifyPassword(stored, candidate string) bool {
	if stored == "" || candidate == "" || len(candidate) > maxPasswordLength {
		return false
	}
	if !strings.HasPrefix(stored, verifierPrefix) {
		return subtle.ConstantTimeCompare([]byte(stored), []byte(candidate)) == 1
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 4 {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10_000 || iter > maxAcceptedCost {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := pbkdf2.Key([]byte(candidate), salt, iter, len(expected), sha256.New)
	return subtle.ConstantTimeCompare(expected, actual) == 1
}

// NeedsRehash returns true if the stored verifier is legacy plaintext or below cost floor.
func NeedsRehash(stored string) bool {
	if !strings.HasPrefix(stored, verifierPrefix) {
		return true
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 4 {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	return err != nil || iter < DefaultPBKDF2Iterations
}

// ValidatePasswordStrength enforces strong operator password rules.
func ValidatePasswordStrength(password, username string) error {
	if len(password) > maxPasswordLength {
		return errors.New("password exceeds maximum length of 256 bytes")
	}
	if password != strings.TrimSpace(password) {
		return errors.New("password must not start or end with whitespace")
	}
	runes := []rune(password)
	if len(runes) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if username != "" && strings.EqualFold(password, username) {
		return errors.New("password must not equal username")
	}
	lower := strings.ToLower(password)
	stripped := strings.TrimRight(lower, "0123456789!@#$%^&*_-.")
	if _, bad := commonPasswords[lower]; bad {
		return errors.New("password is too common")
	}
	if _, bad := commonPasswords[stripped]; bad {
		return errors.New("password is too common")
	}

	allSame := true
	for i := 1; i < len(runes); i++ {
		if runes[i] != runes[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return errors.New("password cannot consist of a single repeated character")
	}

	if hasSequentialRun(runes, 4) {
		return errors.New("password contains sequential characters")
	}

	var hasLower, hasUpper, hasDigit, hasSymbol, hasNonASCII bool
	for _, r := range runes {
		switch {
		case r > 127:
			hasNonASCII = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if hasNonASCII || len(runes) >= 16 {
		return nil
	}
	classes := 0
	for _, b := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if b {
			classes++
		}
	}
	if classes < 2 {
		return errors.New("password under 16 chars must combine at least 2 character classes")
	}
	return nil
}

// IsWeakPassword returns true when ValidatePasswordStrength fails.
func IsWeakPassword(password, username string) bool {
	return ValidatePasswordStrength(password, username) != nil
}

func hasSequentialRun(runes []rune, minLen int) bool {
	if len(runes) < minLen {
		return false
	}
	asc, desc := 1, 1
	for i := 1; i < len(runes); i++ {
		diff := runes[i] - runes[i-1]
		if diff == 1 {
			asc++
			desc = 1
		} else if diff == -1 {
			desc++
			asc = 1
		} else {
			asc, desc = 1, 1
		}
		if asc >= minLen || desc >= minLen {
			return true
		}
	}
	return false
}
