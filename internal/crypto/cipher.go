package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	KeySize     = 32
	blindInfo   = "powergamesdns:blind-index:v1"
	backupInfo  = "powergamesdns:backup-bundle:v1"
	backupMagic = "PGDNSBAK1:"
)

var (
	ErrInvalidKey         = errors.New("master key must be 32 bytes")
	ErrCiphertextTooShort = errors.New("ciphertext too short")
	ErrDecryptFailed      = errors.New("decryption failed or tampered")
)

// Cipher provides AES-256-GCM AEAD encryption and HKDF-derived blind indexing.
type Cipher struct {
	aead      cipher.AEAD
	macKey    []byte
	backupKey []byte
}

// NewCipher constructs a Cipher from a 32-byte master key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	macKey := make([]byte, KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, nil, []byte(blindInfo)), macKey); err != nil {
		return nil, fmt.Errorf("derive mac key: %w", err)
	}

	backupKey := make([]byte, KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, key, nil, []byte(backupInfo)), backupKey); err != nil {
		return nil, fmt.Errorf("derive backup key: %w", err)
	}

	return &Cipher{
		aead:      aead,
		macKey:    macKey,
		backupKey: backupKey,
	}, nil
}

// Encrypt seals plaintext with a random 12-byte nonce using AES-256-GCM.
func (c *Cipher) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt opens an AES-256-GCM blob produced by Encrypt.
func (c *Cipher) Decrypt(blob []byte) ([]byte, error) {
	ns := c.aead.NonceSize()
	if len(blob) < ns+c.aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	plain, err := c.aead.Open(nil, blob[:ns], blob[ns:], nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// EncryptString seals s and encodes it as RawURLEncoding base64.
func (c *Cipher) EncryptString(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	enc, err := c.Encrypt([]byte(s))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(enc), nil
}

// DecryptString decodes and opens a string sealed with EncryptString.
func (c *Cipher) DecryptString(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	plain, err := c.Decrypt(raw)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// BlindIndex returns a deterministic keyed HMAC-SHA256 digest for fast O(1) lookups.
func (c *Cipher) BlindIndex(plaintext string) string {
	mac := hmac.New(sha256.New, c.macKey)
	mac.Write([]byte(plaintext))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SealBackup encrypts an arbitrary backup payload with the HKDF-derived backup key.
func (c *Cipher) SealBackup(payload []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.backupKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := aead.Seal(nonce, nonce, payload, []byte(backupMagic))
	out := make([]byte, len(backupMagic)+len(sealed))
	copy(out, backupMagic)
	copy(out[len(backupMagic):], sealed)
	return out, nil
}

// OpenBackup decrypts a backup envelope created by SealBackup.
func (c *Cipher) OpenBackup(bundle []byte) ([]byte, error) {
	if len(bundle) < len(backupMagic) || string(bundle[:len(backupMagic)]) != backupMagic {
		return nil, errors.New("invalid backup magic header")
	}
	body := bundle[len(backupMagic):]
	block, err := aes.NewCipher(c.backupKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(body) < ns+aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	plain, err := aead.Open(nil, body[:ns], body[ns:], []byte(backupMagic))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}
