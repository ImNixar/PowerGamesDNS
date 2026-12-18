package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

const maxBackupSize = 64 * 1024 * 1024 // 64 MiB

// BackupExportPayload represents a JSON-portable, AES-256-GCM sealed PowerGamesDNS state snapshot
// that can be exported and restored directly from the Web UI or CLI without replacing master.key.
type BackupExportPayload struct {
	Version      string                         `json:"version"`
	ExportedAt   time.Time                      `json:"exported_at"`
	Clients      []database.Client              `json:"clients"`
	Policies     []database.Policy              `json:"policies"`
	AllowAll     bool                           `json:"allow_all"`
	Access       *database.AccessConfig         `json:"access,omitempty"`
	Rules        *database.RuleSettings         `json:"rules,omitempty"`
	DNSSettings  *database.DNSSettings          `json:"dns,omitempty"`
	SNISettings  *database.SNIProxySettings     `json:"sniproxy,omitempty"`
	Subscription *database.SubscriptionSnapshot `json:"subscription,omitempty"`
}

// ExportEncryptedBackup exports clients, policies, and core routing/access settings sealed with master.key.
func ExportEncryptedBackup(db *database.DB) ([]byte, error) {
	clients, err := db.ListClients()
	if err != nil {
		return nil, err
	}
	policies, err := db.ListPolicies()
	if err != nil {
		return nil, err
	}
	var allowAll bool
	_, _ = db.GetSetting("allow_all", &allowAll)

	var accessCfg database.AccessConfig
	var accessPtr *database.AccessConfig
	if ok, _ := db.GetSetting("access", &accessCfg); ok {
		accessPtr = &accessCfg
	}

	var ruleCfg database.RuleSettings
	var rulesPtr *database.RuleSettings
	if ok, _ := db.GetSetting("rules", &ruleCfg); ok {
		rulesPtr = &ruleCfg
	}

	var dnsCfg database.DNSSettings
	var dnsPtr *database.DNSSettings
	if ok, _ := db.GetSetting("dns", &dnsCfg); ok {
		dnsPtr = &dnsCfg
	}

	var sniCfg database.SNIProxySettings
	var sniPtr *database.SNIProxySettings
	if ok, _ := db.GetSetting("sniproxy", &sniCfg); ok {
		sniPtr = &sniCfg
	}

	var subCfg database.SubscriptionSettings
	var subPtr *database.SubscriptionSnapshot
	if ok, _ := db.GetSetting("subscription", &subCfg); ok {
		snap := subCfg.Snapshot()
		subPtr = &snap
	}

	payload := BackupExportPayload{
		Version:      version.Short(),
		ExportedAt:   time.Now().UTC(),
		Clients:      clients,
		Policies:     policies,
		AllowAll:     allowAll,
		Access:       accessPtr,
		Rules:        rulesPtr,
		DNSSettings:  dnsPtr,
		SNISettings:  sniPtr,
		Subscription: subPtr,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return db.Cipher().SealBackup(raw)
}

// ImportEncryptedBackup opens a sealed .pgdnsbak bundle and restores clients, policies, and rules live.
func ImportEncryptedBackup(db *database.DB, bundle []byte) (BackupExportPayload, error) {
	if len(bundle) > maxBackupSize {
		return BackupExportPayload{}, errors.New("backup bundle exceeds 64 MiB limit")
	}
	plain, err := db.Cipher().OpenBackup(bundle)
	if err != nil {
		return BackupExportPayload{}, fmt.Errorf("open encrypted backup: %w", err)
	}
	var payload BackupExportPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return BackupExportPayload{}, fmt.Errorf("parse backup payload: %w", err)
	}
	for _, c := range payload.Clients {
		if c.ID == "" {
			continue
		}
		if err := db.SaveClient(c); err != nil {
			return BackupExportPayload{}, err
		}
	}
	for _, p := range payload.Policies {
		if p.Key == "" {
			continue
		}
		if err := db.SavePolicy(p); err != nil {
			return BackupExportPayload{}, err
		}
	}
	if err := db.SetSetting("allow_all", payload.AllowAll); err != nil {
		return BackupExportPayload{}, err
	}
	if payload.Access != nil {
		if err := db.SetSetting("access", payload.Access); err != nil {
			return BackupExportPayload{}, err
		}
	}
	if payload.Rules != nil {
		if err := db.SetSetting("rules", payload.Rules); err != nil {
			return BackupExportPayload{}, err
		}
	}
	return payload, nil
}

// CreateFullTarGz writes a complete data.db + master.key + config.json + certs archive for offline disaster recovery.
func CreateFullTarGz(dataDir, outPath string, db *database.DB) (string, error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return "", err
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	addFile := func(name string, data []byte, mode int64) error {
		hdr := &tar.Header{
			Name:    name,
			Size:    int64(len(data)),
			Mode:    mode,
			ModTime: time.Now(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	if db != nil {
		snap, err := db.SnapshotBytes()
		if err != nil {
			return "", err
		}
		if err := addFile("data.db", snap, 0o600); err != nil {
			return "", err
		}
	}

	for _, name := range []string{"master.key", "config.json"} {
		p := filepath.Join(dataDir, name)
		if b, err := os.ReadFile(p); err == nil {
			if err := addFile(name, b, 0o600); err != nil {
				return "", err
			}
		}
	}

	certDir := filepath.Join(dataDir, "certs")
	if entries, err := os.ReadDir(certDir); err == nil {
		for _, ent := range entries {
			if ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
				continue
			}
			b, rErr := os.ReadFile(filepath.Join(certDir, ent.Name()))
			if rErr != nil {
				continue
			}
			mode := int64(0o644)
			if strings.HasSuffix(ent.Name(), ".key") || strings.HasSuffix(ent.Name(), ".pem") {
				mode = 0o600
			}
			if err := addFile("certs/"+ent.Name(), b, mode); err != nil {
				return "", err
			}
		}
	}

	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gw.Close(); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}

	sumBytes, err := os.ReadFile(outPath)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(sumBytes)
	_ = crypto.KeySize // keep import clear
	return hex.EncodeToString(sum[:]), nil
}

// VerifyTarGzChecksum computes SHA-256 over a reader.
func VerifyTarGzChecksum(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	_ = buf
	return hex.EncodeToString(h.Sum(nil)), nil
}
