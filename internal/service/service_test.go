package service

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

func TestClientCIDRAndBackupRestore(t *testing.T) {
	dir := t.TempDir()
	key, _, err := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database.Create(filepath.Join(dir, "data.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	cs, err := NewClientService(db, false)
	if err != nil {
		t.Fatal(err)
	}

	c, err := cs.ProvisionClient(ProvisionRequest{
		Name:              "GamerCIDR",
		Days:              30,
		AllowedIPs:        []string{"198.51.100.0/24"},
		TrafficLimitGB:    10,
		TrafficResetCycle: "monthly",
		SyncMode:          "one_tap",
	})
	if err != nil {
		t.Fatalf("ProvisionClient: %v", err)
	}

	if ok, got := cs.IsIPAllowed("198.51.100.42"); !ok || got == nil || got.ID != c.ID {
		t.Fatalf("expected CIDR match, ok=%v got=%v", ok, got)
	}
	if ok, _ := cs.IsIPAllowed("203.0.113.5"); ok {
		t.Fatal("expected unknown IP to be refused in whitelist mode")
	}

	// 1-Tap sync should succeed without secret while preserving CIDR!
	updated, err := cs.RegisterIP(c.Token, "", "203.0.113.5")
	if err != nil {
		t.Fatalf("RegisterIP one_tap failed: %v", err)
	}
	if ok, _ := cs.IsIPAllowed("203.0.113.5"); !ok {
		t.Fatal("expected synced IP to be allowed")
	}
	if len(updated.AllowedIPs) != 2 {
		t.Fatalf("expected both new IP and preserved CIDR, got %v", updated.AllowedIPs)
	}

	// Export encrypted backup, delete client, restore backup
	bundle, err := ExportEncryptedBackup(db)
	if err != nil {
		t.Fatalf("ExportEncryptedBackup: %v", err)
	}
	if err := cs.DeleteClient(c.ID); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	if _, err := db.GetClient(c.ID); err == nil {
		t.Fatal("expected deleted client to be absent")
	}
	payload, err := ImportEncryptedBackup(db, bundle)
	if err != nil {
		t.Fatalf("ImportEncryptedBackup: %v", err)
	}
	if len(payload.Clients) != 1 || payload.Clients[0].ID != c.ID {
		t.Fatalf("unexpected restored payload: %+v", payload)
	}
	_ = time.Now()
}
