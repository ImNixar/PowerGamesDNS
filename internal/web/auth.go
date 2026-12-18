package web

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/ImNixar/PowerGamesDNS/internal/auth"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
)

func extractAuthToken(r *http.Request, allowQuery bool) string {
	if authHdr := r.Header.Get("Authorization"); authHdr != "" {
		if len(authHdr) > 7 && strings.EqualFold(authHdr[:7], "Bearer ") {
			return strings.TrimSpace(authHdr[7:])
		}
	}
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key
	}
	if allowQuery {
		if q := strings.TrimSpace(r.URL.Query().Get("token")); q != "" {
			return q
		}
	}
	return ""
}

func (ws *WebServer) verifyAdminPassword(candidate string) bool {
	ws.kdfGate <- struct{}{}
	defer func() { <-ws.kdfGate }()

	_, storedHash, _ := ws.settings.GetAdminCredentials()
	return crypto.VerifyPassword(storedHash, candidate)
}

// requireAuth allows ONLY active dashboard session tokens (master API keys are rejected).
func (ws *WebServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := extractAuthToken(r, false)
		if tok == "" || ws.sessions == nil {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if _, ok := ws.sessions.Validate(tok); !ok {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		next(w, r)
	}
}

// requireAuthStream guards SSE endpoints using one-time tickets (?ticket=) or valid Bearer/X-API-Key sessions.
func (ws *WebServer) requireAuthStream(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpx.WriteMethodNotAllowed(w, "GET")
			return
		}
		if ticket := strings.TrimSpace(r.URL.Query().Get("ticket")); ticket != "" {
			if ws.sseTickets != nil && ws.sseTickets.Consume(ticket) {
				next(w, r)
				return
			}
			httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid or expired stream ticket")
			return
		}
		tok := extractAuthToken(r, false)
		if tok != "" && ws.sessions != nil {
			if _, ok := ws.sessions.Validate(tok); ok {
				next(w, r)
				return
			}
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "authentication required")
	}
}

// requireAuthWithMasterKey permits either a live dashboard session OR the master API key (for TUI lockout recovery).
func (ws *WebServer) requireAuthWithMasterKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := extractAuthToken(r, false)
		if tok != "" {
			if ws.sessions != nil {
				if _, ok := ws.sessions.Validate(tok); ok {
					next(w, r)
					return
				}
			}
			masterKey := ws.settings.GetAPIKey()
			if masterKey != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(masterKey)) == 1 {
				next(w, r)
				return
			}
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "authentication required")
	}
}

func (ws *WebServer) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	clientIP := netutil.ClientIP(r)
	if blocked, rem := ws.loginTracker.IsBlocked(clientIP); blocked {
		httpx.WriteJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":               "too many failed login attempts; try again later",
			"retry_after_seconds": int(rem.Seconds()),
		})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	adminUser, storedHash, weak := ws.settings.GetAdminCredentials()
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(adminUser)) == 1

	ldapEnabled, ldapURL, bindDN, bindPwd, baseDN, userAttr, ldapMode := ws.authSettings.LDAPConfig()
	primaryOK := false

	switch {
	case ldapEnabled && ldapMode == "ldap":
		if userOK && ws.ldapAuth != nil {
			err := ws.ldapAuth.Authenticate(auth.LDAPConfig{
				ServerURL:    ldapURL,
				BindDN:       bindDN,
				BindPassword: bindPwd,
				BaseDN:       baseDN,
				UserAttr:     userAttr,
			}, req.Username, req.Password)
			primaryOK = err == nil
		}
	case ldapEnabled && ldapMode == "both":
		if userOK && ws.ldapAuth != nil {
			err := ws.ldapAuth.Authenticate(auth.LDAPConfig{
				ServerURL:    ldapURL,
				BindDN:       bindDN,
				BindPassword: bindPwd,
				BaseDN:       baseDN,
				UserAttr:     userAttr,
			}, req.Username, req.Password)
			if err == nil {
				primaryOK = true
			}
		}
		if !primaryOK {
			pwOK := ws.verifyAdminPassword(req.Password)
			primaryOK = userOK && pwOK
		}
	default:
		// Always run KDF verification so invalid usernames don't create a fast timing oracle.
		pwOK := ws.verifyAdminPassword(req.Password)
		primaryOK = userOK && pwOK
	}

	if !primaryOK {
		ws.loginTracker.RecordFailure(clientIP)
		httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	// Only reveal 2FA requirement after primary password/LDAP factor succeeds.
	if ws.authSettings.IsTOTPEnabled() {
		if strings.TrimSpace(req.Code) == "" {
			httpx.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":              "two-factor authentication code required",
				"twofactor_required": true,
			})
			return
		}
		if err := ws.VerifySingleUseTOTP(req.Code); err != nil {
			ws.loginTracker.RecordFailure(clientIP)
			httpx.WriteJSON(w, http.StatusUnauthorized, map[string]any{
				"error":              err.Error(),
				"twofactor_required": true,
			})
			return
		}
	}

	// Transparently upgrade legacy password hashes on login.
	if crypto.NeedsRehash(storedHash) && (!ldapEnabled || ldapMode != "ldap") {
		if newHash, err := crypto.HashPassword(req.Password); err == nil {
			isWeak := crypto.IsWeakPassword(req.Password, adminUser)
			_ = ws.settings.UpdateAndPersist(ws.db, func(s *database.ServerSettings) {
				s.AdminPassword = newHash
				s.AdminPasswordWeak = isWeak
			})
			weak = isWeak
		}
	}

	tok, err := ws.sessions.Create(adminUser)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	ws.loginTracker.ClearIP(clientIP)

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"token":         tok,
		"username":      adminUser,
		"password_weak": weak,
	})
}

func (ws *WebServer) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	if tok := extractAuthToken(r, false); tok != "" {
		ws.sessions.Delete(tok)
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (ws *WebServer) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	adminUser, _, weak := ws.settings.GetAdminCredentials()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"username":      adminUser,
		"password_weak": weak,
		"totp_enabled":  ws.authSettings.IsTOTPEnabled(),
	})
}

func (ws *WebServer) handleAuthUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		IP   string `json:"ip"`
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if ws.authSettings.IsTOTPEnabled() {
		if err := ws.VerifySingleUseTOTP(req.Code); err != nil {
			httpx.WriteJSONError(w, http.StatusUnauthorized, err.Error())
			return
		}
	}
	ws.loginTracker.ClearIP(strings.TrimSpace(req.IP))
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"status": "unlocked",
		"ip":     req.IP,
	})
}

func (ws *WebServer) handleSSETicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	adminUser, _, _ := ws.settings.GetAdminCredentials()
	ticket, err := ws.sseTickets.Issue(adminUser)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to issue ticket")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"ticket":     ticket,
		"expires_in": int(sseTicketTTL.Seconds()),
	})
}

func (ws *WebServer) handleConfigServer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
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

	curUser, _, _ := ws.settings.GetAdminCredentials()
	nextUser := strings.TrimSpace(req.NewUsername)
	if nextUser == "" {
		nextUser = curUser
	}
	if req.NewPassword != "" {
		if err := crypto.ValidatePasswordStrength(req.NewPassword, nextUser); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	var nextHash string
	if req.NewPassword != "" {
		var err error
		nextHash, err = crypto.HashPassword(req.NewPassword)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "password hashing failed")
			return
		}
	}

	if err := ws.settings.UpdateAndPersist(ws.db, func(s *database.ServerSettings) {
		s.AdminUsername = nextUser
		if nextHash != "" {
			s.AdminPassword = nextHash
			s.AdminPasswordWeak = false
		}
	}); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "failed to save credentials")
		return
	}

	ws.sessions.DeleteAll()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "credentials_updated"})
}
