package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
)

type staticCertSource struct {
	cert *tls.Certificate
}

func (s staticCertSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.cert, nil
}

func selfSignedForTest(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestServerStartWithTLSAndRebind(t *testing.T) {
	m := matcher.NewMatcher()
	c := cache.NewCache(100, 60, 3600)
	defer c.Close()
	h := NewHandler("127.0.0.1", m, c, nil, nil, nil, nil, 0)
	cert := selfSignedForTest(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	// Use high unprivileged ephemeral ports for test
	srv := NewServer("127.0.0.1", 15353, 18530, 18443, h, tlsCfg, http.NewServeMux())
	if err := srv.Start(); err != nil {
		t.Fatalf("Server.Start with TLS: %v", err)
	}
	defer srv.Stop()

	srv.SetDOTCertSource(staticCertSource{cert: &cert})
	if err := srv.RebindTLS(); err != nil {
		t.Fatalf("Server.RebindTLS: %v", err)
	}
}
