package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	xacme "golang.org/x/crypto/acme"
)

const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	RenewBefore           = 30 * 24 * time.Hour
)

// RunState describes the live progress of an in-process ACME issuance job.
type RunState struct {
	Running     bool      `json:"running"`
	Purpose     string    `json:"purpose,omitempty"`
	Domain      string    `json:"domain,omitempty"`
	ProgressPct int       `json:"progress_pct"`
	Message     string    `json:"message,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Manager implements an in-process RFC 8555 ACME HTTP-01 client sharing port 80 with the SNI proxy.
type Manager struct {
	certDir      string
	directoryURL string

	mu         sync.Mutex
	accountKey *ecdsa.PrivateKey
	client     *xacme.Client
	challenges map[string]challengeEntry
	running    bool
	state      RunState
}

type challengeEntry struct {
	domain string
	body   string
}

// NewManager constructs an ACME Manager storing issued certificates inside certDir.
func NewManager(certDir string, accountKeyPEM string) (*Manager, error) {
	if certDir == "" {
		certDir = "certs"
	}
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, err
	}
	var key *ecdsa.PrivateKey
	if strings.TrimSpace(accountKeyPEM) != "" {
		if blk, _ := pem.Decode([]byte(accountKeyPEM)); blk != nil {
			if parsed, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				key = parsed
			}
		}
	}
	return &Manager{
		certDir:      certDir,
		directoryURL: LetsEncryptProduction,
		accountKey:   key,
		challenges:   make(map[string]challengeEntry),
	}, nil
}

// ExportAccountKeyPEM returns the ECDSA account private key as PEM for encrypted BoltDB persistence.
func (m *Manager) ExportAccountKeyPEM() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accountKey == nil {
		return "", nil
	}
	der, err := x509.MarshalECPrivateKey(m.accountKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), nil
}

// ChallengeResponse implements proxy.ChallengeResponder for port-80 HTTP-01 verification.
func (m *Manager) ChallengeResponse(host, token string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSpace(host))

	m.mu.Lock()
	defer m.mu.Unlock()
	ent, ok := m.challenges[token]
	if !ok {
		return "", false
	}
	if ent.domain != "" && ent.domain != host {
		return "", false
	}
	return ent.body, true
}

// Status returns a snapshot of the current/last ACME issuance job.
func (m *Manager) Status() RunState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Manager) setState(running bool, purpose, domain string, pct int, msg, lastErr string) {
	m.mu.Lock()
	m.running = running
	m.state = RunState{
		Running:     running,
		Purpose:     purpose,
		Domain:      domain,
		ProgressPct: pct,
		Message:     msg,
		LastError:   lastErr,
		UpdatedAt:   time.Now(),
	}
	m.mu.Unlock()
}

// Issue obtains a new Let's Encrypt certificate for domain via HTTP-01 and persists it to certDir.
func (m *Manager) Issue(ctx context.Context, domain, email, purpose string) (certPath, keyPath string, err error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return "", "", errors.New("domain is required")
	}

	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return "", "", errors.New("an ACME issuance job is already running")
	}
	m.running = true
	m.state = RunState{Running: true, Purpose: purpose, Domain: domain, ProgressPct: 10, Message: "Preparing ACME account", UpdatedAt: time.Now()}
	if m.accountKey == nil {
		k, kErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kErr != nil {
			m.running = false
			m.mu.Unlock()
			return "", "", kErr
		}
		m.accountKey = k
	}
	if m.client == nil {
		m.client = &xacme.Client{
			Key:          m.accountKey,
			DirectoryURL: m.directoryURL,
			HTTPClient: &http.Client{
				Timeout: 20 * time.Second,
				Transport: &http.Transport{
					DialContext: (&net.Dialer{
						Timeout:       8 * time.Second,
						FallbackDelay: 300 * time.Millisecond,
					}).DialContext,
					TLSHandshakeTimeout: 8 * time.Second,
				},
			},
		}
	}
	client := m.client
	m.mu.Unlock()

	defer func() {
		if err != nil {
			m.setState(false, purpose, domain, 0, "Failed", err.Error())
		}
	}()

	acct := &xacme.Account{}
	if email != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(email)}
	}
	if _, regErr := client.Register(ctx, acct, xacme.AcceptTOS); regErr != nil && !errors.Is(regErr, xacme.ErrAccountAlreadyExists) {
		return "", "", fmt.Errorf("acme register: %w", regErr)
	}

	m.setState(true, purpose, domain, 30, "Creating order", "")
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
	if err != nil {
		return "", "", fmt.Errorf("acme authorize order: %w", err)
	}

	var activeTokens []string
	defer func() {
		m.mu.Lock()
		for _, tok := range activeTokens {
			delete(m.challenges, tok)
		}
		m.mu.Unlock()
	}()

	m.setState(true, purpose, domain, 50, "Solving HTTP-01 challenge", "")
	for _, authURL := range order.AuthzURLs {
		authz, aErr := client.GetAuthorization(ctx, authURL)
		if aErr != nil {
			return "", "", fmt.Errorf("acme get authorization: %w", aErr)
		}
		if authz.Status == xacme.StatusValid {
			continue
		}
		var ch *xacme.Challenge
		for _, cand := range authz.Challenges {
			if cand.Type == "http-01" {
				ch = cand
				break
			}
		}
		if ch == nil {
			return "", "", errors.New("acme: server offered no http-01 challenge")
		}
		respBody, rErr := client.HTTP01ChallengeResponse(ch.Token)
		if rErr != nil {
			return "", "", rErr
		}
		m.mu.Lock()
		m.challenges[ch.Token] = challengeEntry{domain: domain, body: respBody}
		m.mu.Unlock()
		activeTokens = append(activeTokens, ch.Token)

		if _, accErr := client.Accept(ctx, ch); accErr != nil {
			return "", "", fmt.Errorf("acme accept challenge: %w", accErr)
		}
		if _, wErr := client.WaitAuthorization(ctx, authz.URI); wErr != nil {
			return "", "", fmt.Errorf("acme wait authorization: %w", wErr)
		}
	}

	m.setState(true, purpose, domain, 75, "Finalizing certificate", "")
	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return "", "", fmt.Errorf("acme wait order: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, leafKey)
	if err != nil {
		return "", "", err
	}
	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return "", "", fmt.Errorf("acme finalize cert: %w", err)
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(m.certDir, domain+".crt")
	keyPath = filepath.Join(m.certDir, domain+".key")
	if err := atomicWriteFile(certPath, certBuf.Bytes(), 0o644); err != nil {
		return "", "", err
	}
	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}

	m.setState(false, purpose, domain, 100, "Certificate issued", "")
	return certPath, keyPath, nil
}

// NeedsRenewal returns true when certPath is missing, invalid, or has less than RenewBefore validity left.
func NeedsRenewal(certPath string) bool {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return true
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return true
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return true
	}
	return time.Until(cert.NotAfter) < RenewBefore
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}
