package crypto

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestCipherRoundTripAndBackup(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	key, created, err := LoadOrGenerateMasterKey(keyPath)
	if err != nil || !created || len(key) != KeySize {
		t.Fatalf("LoadOrGenerateMasterKey failed: created=%v err=%v", created, err)
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	enc, err := c.EncryptString("secret-token-123")
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}
	dec, err := c.DecryptString(enc)
	if err != nil || dec != "secret-token-123" {
		t.Fatalf("DecryptString mismatch: got %q err=%v", dec, err)
	}

	if c.BlindIndex("abc") != c.BlindIndex("abc") || c.BlindIndex("abc") == c.BlindIndex("abd") {
		t.Fatal("BlindIndex determinism/uniqueness failed")
	}

	payload := []byte(`{"clients":["a","b"]}`)
	bundle, err := c.SealBackup(payload)
	if err != nil {
		t.Fatalf("SealBackup: %v", err)
	}
	opened, err := c.OpenBackup(bundle)
	if err != nil || !bytes.Equal(opened, payload) {
		t.Fatalf("OpenBackup mismatch: err=%v", err)
	}
}

func TestPasswordHashAndPolicy(t *testing.T) {
	if err := ValidatePasswordStrength("1234567890", "admin"); err == nil {
		t.Fatal("expected sequential weak password to fail")
	}
	if err := ValidatePasswordStrength("Sup3r!SecurePass", "admin"); err != nil {
		t.Fatalf("expected strong password to pass, got: %v", err)
	}
	h, err := HashPassword("Sup3r!SecurePass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(h, "Sup3r!SecurePass") {
		t.Fatal("VerifyPassword failed on valid password")
	}
	if VerifyPassword(h, "wrong") {
		t.Fatal("VerifyPassword accepted wrong password")
	}
}
