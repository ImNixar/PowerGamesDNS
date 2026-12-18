package web

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/service/acme"
)

const acmeIssueTimeout = 90 * time.Second

func (ws *WebServer) handleACMEStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	if ws.acmeMgr == nil {
		httpx.WriteJSON(w, http.StatusOK, acme.RunState{Message: "ACME manager not configured"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ws.acmeMgr.Status())
}

func (ws *WebServer) handleTLSIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	if ws.acmeMgr == nil {
		httpx.WriteJSONError(w, http.StatusServiceUnavailable, "ACME manager unavailable")
		return
	}
	var req struct {
		Domain  string `json:"domain"`
		Email   string `json:"email"`
		Purpose string `json:"purpose"` // "panel" (default), "subscription", "dot"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "domain is required")
		return
	}
	purpose := strings.ToLower(strings.TrimSpace(req.Purpose))
	if purpose == "" {
		purpose = "panel"
	}
	if purpose != "panel" && purpose != "subscription" && purpose != "dot" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "purpose must be panel, subscription, or dot")
		return
	}

	if !ws.acmeRunning.CompareAndSwap(false, true) {
		httpx.WriteJSONError(w, http.StatusConflict, "certificate issuance already in progress")
		return
	}

	go func() {
		defer ws.acmeRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), acmeIssueTimeout)
		defer cancel()

		certPath, keyPath, err := ws.acmeMgr.Issue(ctx, domain, req.Email, purpose)
		if err != nil {
			log.Printf("[ACME] issue (%s) for %s failed: %v", purpose, domain, err)
			return
		}
		if pemKey, kErr := ws.acmeMgr.ExportAccountKeyPEM(); kErr == nil && pemKey != "" {
			_ = ws.db.SetSetting("acme", map[string]string{"account_key": pemKey})
		}

		switch purpose {
		case "panel":
			_ = ws.tlsSettings.SetACME(ws.db, true, domain, req.Email)
			_ = ws.tlsSettings.SetCertPaths(ws.db, certPath, keyPath)
			if ws.certHolder != nil {
				_ = ws.certHolder.Load(certPath, keyPath)
			}
			if ws.tlsSettings.GetDoTDomain() == "" {
				_ = ws.applyDotPurpose(certPath, keyPath)
			}
		case "subscription":
			_ = ws.subSettings.Apply(ws.db, func(s *database.SubscriptionSettings) {
				s.Domain = domain
				s.CertPath = certPath
				s.KeyPath = keyPath
				s.UsePanelCertificate = false
			})
			_ = ws.rebindSubscriberListener()
		case "dot":
			_ = ws.tlsSettings.SetDoTDomain(ws.db, domain)
			_ = ws.applyDotPurpose(certPath, keyPath)
		}
		log.Printf("[ACME] issued and hot-swapped certificate for %s (%s)", domain, purpose)
	}()

	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{
		"status":  "issuing",
		"domain":  domain,
		"purpose": purpose,
	})
}

func (ws *WebServer) applyDotPurpose(certPath, keyPath string) error {
	ws.dotHolderMu.Lock()
	defer ws.dotHolderMu.Unlock()
	if ws.dotCertHolder == nil {
		h := newCertHolder(nil)
		if err := h.Load(certPath, keyPath); err != nil {
			return err
		}
		ws.dotCertHolder = h
		if ws.dnsRebind != nil {
			return ws.dnsRebind(h)
		}
		return nil
	}
	return ws.dotCertHolder.Load(certPath, keyPath)
}

// StartACMEIfNeeded launches initial Let's Encrypt issuance asynchronously in the background
// when auto_cert is enabled and no valid certificate exists yet, so DNS & Control Socket never block.
func (ws *WebServer) StartACMEIfNeeded() {
	if ws.acmeMgr == nil {
		return
	}
	snap := ws.tlsSettings.Snapshot()
	if !snap.AutoCert || snap.Domain == "" {
		return
	}
	if service.ValidateDomainCertificate(snap.CertPath, snap.KeyPath, snap.Domain) == nil {
		return
	}
	if !ws.acmeRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer ws.acmeRunning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), acmeIssueTimeout)
		defer cancel()
		log.Printf("[ACME] issuing initial certificate for %s via port 80 HTTP-01...", snap.Domain)
		certPath, keyPath, err := ws.acmeMgr.Issue(ctx, snap.Domain, snap.Email, "panel")
		if err != nil {
			log.Printf("[ACME] initial issue failed for %s: %v (panel running with fallback cert; retry from Settings or check port 80 / DNS A record)", snap.Domain, err)
			return
		}
		if pemKey, kErr := ws.acmeMgr.ExportAccountKeyPEM(); kErr == nil && pemKey != "" {
			_ = ws.db.SetSetting("acme", map[string]string{"account_key": pemKey})
		}
		_ = ws.tlsSettings.SetCertPaths(ws.db, certPath, keyPath)
		if ws.certHolder != nil {
			_ = ws.certHolder.Load(certPath, keyPath)
		}
		if ws.tlsSettings.GetDoTDomain() == "" {
			_ = ws.applyDotPurpose(certPath, keyPath)
		}
		_ = ws.rebindSubscriberListener()
		log.Printf("[ACME] initial certificate issued and hot-swapped for %s", snap.Domain)
	}()
}

// RenewIfDue renews the panel certificate if < 30 days remain.
func (ws *WebServer) RenewIfDue(ctx context.Context) {
	if ws.acmeMgr == nil {
		return
	}
	snap := ws.tlsSettings.Snapshot()
	if !snap.AutoCert || snap.Domain == "" {
		return
	}
	certFile := snap.CertPath
	if certFile == "" {
		certFile = filepath.Join(ws.certDir, snap.Domain+".crt")
	}
	if !acme.NeedsRenewal(certFile) {
		return
	}
	certPath, keyPath, err := ws.acmeMgr.Issue(ctx, snap.Domain, snap.Email, "panel")
	if err != nil {
		log.Printf("[ACME] panel renewal failed for %s: %v", snap.Domain, err)
		return
	}
	_ = ws.tlsSettings.SetCertPaths(ws.db, certPath, keyPath)
	if ws.certHolder != nil {
		_ = ws.certHolder.Load(certPath, keyPath)
	}
}

// RenewSubscriptionIfDue renews a distinct subscription portal certificate if due.
func (ws *WebServer) RenewSubscriptionIfDue(ctx context.Context) {
	if ws.acmeMgr == nil {
		return
	}
	sub := ws.subSettings.Snapshot()
	if sub.UsePanelCertificate || sub.Domain == "" || !acme.NeedsRenewal(sub.CertPath) {
		return
	}
	tlsSnap := ws.tlsSettings.Snapshot()
	certPath, keyPath, err := ws.acmeMgr.Issue(ctx, sub.Domain, tlsSnap.Email, "subscription")
	if err != nil {
		log.Printf("[ACME] subscription renewal failed for %s: %v", sub.Domain, err)
		return
	}
	_ = ws.subSettings.Apply(ws.db, func(s *database.SubscriptionSettings) {
		s.CertPath = certPath
		s.KeyPath = keyPath
	})
	_ = ws.rebindSubscriberListener()
}

// RenewDOTIfDue renews a dedicated DoT/DoH certificate if due.
func (ws *WebServer) RenewDOTIfDue(ctx context.Context) {
	if ws.acmeMgr == nil {
		return
	}
	tlsSnap := ws.tlsSettings.Snapshot()
	if tlsSnap.DoTDomain == "" {
		return
	}
	certFile := filepath.Join(ws.certDir, tlsSnap.DoTDomain+".crt")
	if !acme.NeedsRenewal(certFile) {
		return
	}
	certPath, keyPath, err := ws.acmeMgr.Issue(ctx, tlsSnap.DoTDomain, tlsSnap.Email, "dot")
	if err != nil {
		log.Printf("[ACME] DoT renewal failed for %s: %v", tlsSnap.DoTDomain, err)
		return
	}
	_ = ws.applyDotPurpose(certPath, keyPath)
}
