package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/auth"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
)

const totpReplayWindow = 90 * time.Second

type totpReplayGuard struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func newTOTPReplayGuard() *totpReplayGuard {
	return &totpReplayGuard{
		used: make(map[string]time.Time),
	}
}

func (g *totpReplayGuard) checkAndConsume(code string) bool {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, exp := range g.used {
		if now.After(exp) {
			delete(g.used, k)
		}
	}
	if exp, seen := g.used[code]; seen && now.Before(exp) {
		return false
	}
	g.used[code] = now.Add(totpReplayWindow)
	return true
}

// VerifySingleUseTOTP validates code against active secret and prevents replay within 90s.
func (ws *WebServer) VerifySingleUseTOTP(code string) error {
	code = strings.TrimSpace(code)
	secret := ws.authSettings.GetTOTPSecret()
	if secret == "" {
		return errors.New("TOTP not enabled")
	}
	if !auth.ValidateTOTP(secret, code) {
		return errors.New("invalid two-factor code")
	}
	if !ws.totpGuard.checkAndConsume(code) {
		return errors.New("two-factor code already used; wait for next 30s code")
	}
	return nil
}

func (ws *WebServer) handle2FAStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	snap := ws.authSettings.Snapshot()
	pending := ""
	if snap.TOTPPending != "" {
		pending = "present"
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":      snap.TOTPEnabled,
		"totp_pending":      pending,
		"totp_confirmed_at": snap.TOTPConfirmedAt,
	})
}

func (ws *WebServer) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if !ws.verifyAdminPassword(req.CurrentPassword) {
		httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to generate secret")
		return
	}
	if err := ws.authSettings.SetTOTPPending(ws.db, secret); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to save pending TOTP")
		return
	}
	adminUser, _, _ := ws.settings.GetAdminCredentials()
	uri := auth.BuildOTPAuthURI("PowerGamesDNS", adminUser, secret)
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (ws *WebServer) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if !ws.verifyAdminPassword(req.CurrentPassword) {
		httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	pending := ws.authSettings.GetTOTPPending()
	if pending == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "no pending 2FA setup; call /api/auth/2fa/setup first")
		return
	}
	code := strings.TrimSpace(req.Code)
	if !auth.ValidateTOTP(pending, code) || !ws.totpGuard.checkAndConsume(code) {
		httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid or already used verification code")
		return
	}
	if err := ws.authSettings.ConfirmTOTP(ws.db, time.Now()); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to enable 2FA")
		return
	}
	ws.sessions.DeleteAll()
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"totp_enabled": true})
}

func (ws *WebServer) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if !ws.verifyAdminPassword(req.CurrentPassword) {
		httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid current password")
		return
	}
	if ws.authSettings.IsTOTPEnabled() {
		if err := ws.VerifySingleUseTOTP(req.Code); err != nil {
			httpx.WriteJSONError(w, http.StatusUnauthorized, err.Error())
			return
		}
	}
	if err := ws.authSettings.DisableTOTP(ws.db); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to disable 2FA")
		return
	}
	ws.sessions.DeleteAll()
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"totp_enabled": false})
}

func (ws *WebServer) handleLDAPSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		snap := ws.authSettings.Snapshot()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"ldap_enabled":    snap.LDAPEnabled,
			"ldap_server_url": snap.LDAPServerURL,
			"ldap_bind_dn":    snap.LDAPBindDN,
			"ldap_base_dn":    snap.LDAPBaseDN,
			"ldap_user_attr":  snap.LDAPUserAttr,
			"ldap_login_mode": snap.LDAPLoginMode,
		})
	case http.MethodPost:
		var req struct {
			CurrentPassword string `json:"current_password"`
			Code            string `json:"code"`
			Enabled         bool   `json:"ldap_enabled"`
			ServerURL       string `json:"ldap_server_url"`
			BindDN          string `json:"ldap_bind_dn"`
			BindPassword    string `json:"ldap_bind_password"`
			BaseDN          string `json:"ldap_base_dn"`
			UserAttr        string `json:"ldap_user_attr"`
			LoginMode       string `json:"ldap_login_mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		if !ws.verifyAdminPassword(req.CurrentPassword) {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid current password")
			return
		}
		if ws.authSettings.IsTOTPEnabled() {
			if err := ws.VerifySingleUseTOTP(req.Code); err != nil {
				httpx.WriteJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
		}
		url := strings.TrimSpace(req.ServerURL)
		if req.Enabled && !strings.HasPrefix(url, "ldap://") && !strings.HasPrefix(url, "ldaps://") {
			httpx.WriteJSONError(w, http.StatusBadRequest, "ldap_server_url must start with ldap:// or ldaps://")
			return
		}
		mode := strings.ToLower(strings.TrimSpace(req.LoginMode))
		if mode != "local" && mode != "ldap" && mode != "both" {
			mode = "local"
		}
		if err := ws.authSettings.SetLDAP(ws.db, req.Enabled, url, req.BindDN, req.BindPassword, req.BaseDN, req.UserAttr, mode); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to save LDAP settings")
			return
		}
		ws.sessions.DeleteAll()
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ldap_updated"})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}
