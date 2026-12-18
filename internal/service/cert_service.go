package service

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

// LoadOrGenerateTLSConfig loads a validated domain certificate or generates a self-signed fallback when no domain is configured.
func LoadOrGenerateTLSConfig(tlsCfg database.TLSSettingsSnapshot, certDir string) (*tls.Config, string, string, error) {
	if certDir == "" {
		certDir = "certs"
	}
	if tlsCfg.Domain != "" {
		candidates := [][2]string{
			{tlsCfg.CertPath, tlsCfg.KeyPath},
			{filepath.Join(certDir, tlsCfg.Domain+".crt"), filepath.Join(certDir, tlsCfg.Domain+".key")},
			{filepath.Join("/etc/letsencrypt/live", tlsCfg.Domain, "fullchain.pem"), filepath.Join("/etc/letsencrypt/live", tlsCfg.Domain, "privkey.pem")},
			{filepath.Join("/opt/powergamesdns/certs", tlsCfg.Domain+".crt"), filepath.Join("/opt/powergamesdns/certs", tlsCfg.Domain+".key")},
			{filepath.Join(certDir, "cert.pem"), filepath.Join(certDir, "key.pem")},
		}
		for _, pair := range candidates {
			if pair[0] == "" || pair[1] == "" {
				continue
			}
			if err := ValidateDomainCertificate(pair[0], pair[1], tlsCfg.Domain); err == nil {
				cert, loadErr := tls.LoadX509KeyPair(pair[0], pair[1])
				if loadErr == nil {
					cfg := &tls.Config{
						Certificates: []tls.Certificate{cert},
						MinVersion:   tls.VersionTLS12,
					}
					return cfg, pair[0], pair[1], nil
				}
			}
		}
		return nil, "", "", fmt.Errorf("no valid TLS certificate found for domain %q", tlsCfg.Domain)
	}

	certPath := filepath.Join(certDir, "selfsigned.crt")
	keyPath := filepath.Join(certDir, "selfsigned.key")
	if _, err := os.Stat(certPath); err == nil {
		if _, err2 := os.Stat(keyPath); err2 == nil {
			if cert, loadErr := tls.LoadX509KeyPair(certPath, keyPath); loadErr == nil {
				return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, certPath, keyPath, nil
			}
		}
	}

	if err := generateSelfSignedCert(certPath, keyPath); err != nil {
		return nil, "", "", err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, "", "", err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, certPath, keyPath, nil
}

// ValidateDomainCertificate ensures a cert/key pair matches domain, is not expired, and is not self-signed.
func ValidateDomainCertificate(certPath, keyPath, domain string) error {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	if len(pair.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return fmt.Errorf("certificate expired or not yet valid (NotAfter=%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	if leaf.Issuer.String() == leaf.Subject.String() && len(pair.Certificate) == 1 {
		return errors.New("self-signed certificate rejected for configured domain")
	}
	if domain != "" {
		if err := leaf.VerifyHostname(strings.TrimSpace(domain)); err != nil {
			return fmt.Errorf("certificate does not match %q: %w", domain, err)
		}
	}
	return nil
}

func generateSelfSignedCert(certPath, keyPath string) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "PowerGamesDNS Local"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "powergamesdns.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600)
}
