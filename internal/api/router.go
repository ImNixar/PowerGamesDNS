package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

// Router mounts both REST API v1 (deprecated) and REST API v2.
type Router struct {
	db       *database.DB
	settings *database.ServerSettings
	clients  *service.ClientService
	stats    *service.StatsService
	matcher  *matcher.Matcher
	cache    *cache.Cache
	sessions *service.SessionManager
	totpGate func(*http.Request) error
}

// NewRouter creates a REST API router.
func NewRouter(
	db *database.DB,
	settings *database.ServerSettings,
	clients *service.ClientService,
	stats *service.StatsService,
	m *matcher.Matcher,
	c *cache.Cache,
	sessions *service.SessionManager,
	totpGate func(*http.Request) error,
) *Router {
	return &Router{
		db:       db,
		settings: settings,
		clients:  clients,
		stats:    stats,
		matcher:  m,
		cache:    c,
		sessions: sessions,
		totpGate: totpGate,
	}
}

// Register attaches all v1 and v2 API endpoints onto mux.
func (a *Router) Register(mux *http.ServeMux) {
	// v1 routes
	mux.HandleFunc("/api/v1/version", a.BindGate(a.DeprecateV1(a.handleVersion)))
	mux.HandleFunc("/api/v1/docs", a.handleDocs)
	mux.HandleFunc("/api/v1/openapi.json", a.BindOrSessionGate(a.handleOpenAPIJSON))
	mux.HandleFunc("/api/v1/status", a.SecurityMiddleware(a.DeprecateV1(a.handleStatus)))
	mux.HandleFunc("/api/v1/clients", a.SecurityMiddleware(a.DeprecateV1(a.handleClients)))
	mux.HandleFunc("/api/v1/clients/", a.SecurityMiddleware(a.DeprecateV1(a.handleClientAction)))
	mux.HandleFunc("/api/v1/policies", a.SecurityMiddleware(a.DeprecateV1(a.handlePolicies)))
	mux.HandleFunc("/api/v1/cache/flush", a.SecurityMiddleware(a.DeprecateV1(a.handleFlushCache)))
	mux.HandleFunc("/api/v1/api-key", a.SecurityMiddleware(a.DeprecateV1(a.handleAPIKey)))
	mux.HandleFunc("/api/server/restart", a.SecurityMiddleware(a.handleRestart))

	// v2 routes
	a.RegisterV2(mux)
}

func (a *Router) apiBindAllowed(r *http.Request) bool {
	if a.settings.GetAPIBind() == "0.0.0.0" {
		return true
	}
	peer := netutil.PeerIP(r)
	addr, err := netip.ParseAddr(peer)
	return err == nil && addr.Unmap().IsLoopback()
}

func (a *Router) hasValidSession(r *http.Request) bool {
	tok := extractKey(r)
	if tok == "" || a.sessions == nil {
		return false
	}
	_, ok := a.sessions.Validate(tok)
	return ok
}

// BindGate enforces the api_bind loopback gate without requiring an API key.
func (a *Router) BindGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.apiBindAllowed(r) {
			httpx.WriteJSONError(w, http.StatusForbidden, "API access restricted to loopback (api_bind=127.0.0.1)")
			return
		}
		next(w, r)
	}
}

// BindOrSessionGate allows loopback requests OR authenticated dashboard admin sessions.
func (a *Router) BindOrSessionGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.apiBindAllowed(r) && !a.hasValidSession(r) {
			httpx.WriteJSONError(w, http.StatusForbidden, "API access restricted to loopback (api_bind=127.0.0.1)")
			return
		}
		next(w, r)
	}
}

// SecurityMiddleware enforces master API key on allowed bind OR authenticated dashboard session.
func (a *Router) SecurityMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		tok := extractKey(r)
		masterKey := a.settings.GetAPIKey()
		keyOK := tok != "" && masterKey != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(masterKey)) == 1
		sessOK := false
		if tok != "" && !keyOK && a.sessions != nil {
			_, sessOK = a.sessions.Validate(tok)
		}
		if !sessOK && !a.apiBindAllowed(r) {
			httpx.WriteJSONError(w, http.StatusForbidden, "API access restricted to loopback (api_bind=127.0.0.1)")
			return
		}
		if tok == "" {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "missing X-API-Key or Bearer token")
			return
		}
		if !keyOK && !sessOK {
			httpx.WriteJSONError(w, http.StatusUnauthorized, "invalid API key or session")
			return
		}
		next(w, r)
	}
}

// DeprecateV1 attaches RFC 8594 / RFC 9745 deprecation headers pointing to API v2.
func (a *Router) DeprecateV1(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Deprecation", "true")
		w.Header().Set("Sunset", "Wed, 01 Jul 2027 00:00:00 GMT")
		w.Header().Set("Link", `</api/v2/version>; rel="successor-version"`)
		next(w, r)
	}
}

func extractKey(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		return k
	}
	if auth := r.Header.Get("Authorization"); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (a *Router) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, version.Get())
}

func (a *Router) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"version":   version.Get(),
		"public_ip": a.settings.GetPublicIP(),
		"api_bind":  a.settings.GetAPIBind(),
		"stats":     a.stats.GetLiveStats(),
	})
}

func (a *Router) handleClients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		views, err := a.clients.ListClientViews(time.Now())
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"clients": views})
	case http.MethodPost:
		var req struct {
			Name              string            `json:"name"`
			Days              int               `json:"days"`
			ExpiresAt         *time.Time        `json:"expires_at"`
			IP                string            `json:"ip"`
			AllowedIPs        []string          `json:"allowed_ips"`
			Enabled           *bool             `json:"enabled"`
			TrafficLimitGB    float64           `json:"traffic_limit_gb"`
			TrafficResetCycle string            `json:"traffic_reset_cycle"`
			PolicyMode        string            `json:"policy_mode"`
			PolicyOverrides   map[string]bool   `json:"policy_overrides"`
			CustomPolicies    []string          `json:"custom_policies"`
			CustomProxied     []string          `json:"custom_proxied"`
			CustomDirect      []string          `json:"custom_direct"`
			CustomBlocked     []string          `json:"custom_blocked"`
			CustomRecords     map[string]string `json:"custom_records"`
			Note              string            `json:"note"`
			SyncMode          string            `json:"sync_mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		c, err := a.clients.ProvisionClient(service.ProvisionRequest{
			Name:              req.Name,
			Days:              req.Days,
			ExpiresAt:         req.ExpiresAt,
			AllowedIP:         req.IP,
			AllowedIPs:        req.AllowedIPs,
			Enabled:           req.Enabled,
			TrafficLimitGB:    req.TrafficLimitGB,
			TrafficResetCycle: req.TrafficResetCycle,
			PolicyMode:        req.PolicyMode,
			PolicyOverrides:   req.PolicyOverrides,
			CustomPolicies:    req.CustomPolicies,
			CustomProxied:     req.CustomProxied,
			CustomDirect:      req.CustomDirect,
			CustomBlocked:     req.CustomBlocked,
			CustomRecords:     req.CustomRecords,
			Note:              req.Note,
			SyncMode:          req.SyncMode,
		})
		if err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, a.clients.ViewClient(c, time.Now()))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *Router) handleClientAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/clients/")
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	id := parts[0]

	if len(parts) == 2 {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		switch parts[1] {
		case "regenerate-uuid":
			c, err := a.clients.RegenerateUUID(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.clients.ViewClient(c, time.Now()))
			return
		case "reset-traffic":
			c, err := a.clients.ResetTraffic(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.clients.ViewClient(c, time.Now()))
			return
		case "regenerate-register-secret", "regenerate-secret":
			c, err := a.clients.RegenerateRegisterSecret(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.clients.ViewClient(c, time.Now()))
			return
		default:
			http.NotFound(w, r)
			return
		}
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		c, err := a.clients.LookupByID(id)
		if err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a.clients.ViewClient(*c, time.Now()))
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Name              *string            `json:"name"`
			Days              *int               `json:"days"`
			DaysToAdd         *int               `json:"days_to_add"`
			ExpiresAt         *time.Time         `json:"expires_at"`
			Lifetime          *bool              `json:"lifetime"`
			AllowedIP         *string            `json:"allowed_ip"`
			AllowedIPs        *[]string          `json:"allowed_ips"`
			UUID              *string            `json:"uuid"`
			Enabled           *bool              `json:"enabled"`
			TrafficLimitGB    *float64           `json:"traffic_limit_gb"`
			TrafficResetCycle *string            `json:"traffic_reset_cycle"`
			PolicyMode        *string            `json:"policy_mode"`
			PolicyOverrides   *map[string]bool   `json:"policy_overrides"`
			CustomPolicies    *[]string          `json:"custom_policies"`
			CustomProxied     *[]string          `json:"custom_proxied"`
			CustomDirect      *[]string          `json:"custom_direct"`
			CustomBlocked     *[]string          `json:"custom_blocked"`
			CustomRecords     *map[string]string `json:"custom_records"`
			SyncMode          *string            `json:"sync_mode"`
			Note              *string            `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		updated, uErr := a.clients.UpdateClient(id, service.UpdateClientRequest{
			Name:              req.Name,
			UUID:              req.UUID,
			Enabled:           req.Enabled,
			AllowedIP:         req.AllowedIP,
			AllowedIPs:        req.AllowedIPs,
			Days:              req.Days,
			DaysToAdd:         req.DaysToAdd,
			ExpiresAt:         req.ExpiresAt,
			Lifetime:          req.Lifetime,
			TrafficLimitGB:    req.TrafficLimitGB,
			TrafficResetCycle: req.TrafficResetCycle,
			PolicyMode:        req.PolicyMode,
			PolicyOverrides:   req.PolicyOverrides,
			CustomPolicies:    req.CustomPolicies,
			CustomProxied:     req.CustomProxied,
			CustomDirect:      req.CustomDirect,
			CustomBlocked:     req.CustomBlocked,
			CustomRecords:     req.CustomRecords,
			Note:              req.Note,
			SyncMode:          req.SyncMode,
		})
		if uErr != nil {
			httpx.WriteClientError(w, uErr)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a.clients.ViewClient(updated, time.Now()))
	case http.MethodDelete:
		if err := a.clients.DeleteClient(id); err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, PUT, PATCH, DELETE")
	}
}

func (a *Router) handlePolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		catalog := matcher.PolicyCatalog()
		items := make([]map[string]any, 0, len(catalog))
		for _, meta := range catalog {
			items = append(items, map[string]any{
				"key":          meta.Key,
				"name":         meta.Name,
				"category":     meta.Category,
				"description":  meta.Description,
				"domain_count": meta.DomainCount,
				"enabled":      a.matcher.IsRuleEnabled(meta.Name),
			})
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"policies": items,
			"catalog":  catalog,
		})
	case http.MethodPost:
		var req struct {
			Key     string `json:"key"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		name, ok := matcher.PresetRuleKeys[req.Key]
		if !ok {
			httpx.WriteJSONError(w, http.StatusNotFound, "unknown policy key")
			return
		}
		a.matcher.SetRuleEnabled(name, req.Enabled)
		_ = a.db.SavePolicy(database.Policy{Key: req.Key, Name: name, Enabled: req.Enabled})
		a.cache.Flush()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"key": req.Key, "name": name, "enabled": req.Enabled})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *Router) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	a.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "flushed"})
}

func (a *Router) handleAPIKey(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		httpx.WriteJSON(w, http.StatusOK, map[string]string{
			"api_key":  a.settings.GetAPIKey(),
			"api_bind": a.settings.GetAPIBind(),
		})
	case http.MethodPost:
		if a.totpGate != nil {
			if err := a.totpGate(r); err != nil {
				httpx.WriteJSONError(w, http.StatusUnauthorized, err.Error())
				return
			}
		}
		newKey, err := crypto.GenerateAPIKey()
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := a.settings.UpdateAndPersist(a.db, func(s *database.ServerSettings) {
			s.APIKey = newKey
		}); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"api_key": newKey})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *Router) handleRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	a.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"status": "cache_flushed_and_reloaded",
	})
}

func (a *Router) handleOpenAPIJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	base := "/" + a.settings.GetAdminPath()
	spec := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":   "PowerGamesDNS REST API",
			"version": version.Short(),
		},
		"servers": []map[string]string{{"url": base}},
		"paths": map[string]any{
			"/api/v2/version":                    map[string]any{"get": map[string]any{"summary": "Get daemon version"}},
			"/api/v2/status":                     map[string]any{"get": map[string]any{"summary": "Get live stats & telemetry"}},
			"/api/v2/clients":                    map[string]any{"get": map[string]any{"summary": "List subscribers (cursor paginated)"}, "post": map[string]any{"summary": "Create subscriber (all user settings: policy_mode, policy_overrides, policy_ids, custom_proxied/direct/blocked/records, quota, expiry, sync_mode)"}},
			"/api/v2/clients/{id}":               map[string]any{"get": map[string]any{"summary": "Get subscriber"}, "patch": map[string]any{"summary": "Update any subscriber setting (name, enabled, allowed_ips, days/days_to_add/expires_at/lifetime, quota, sync_mode, policy_mode, policy_overrides, policy_ids, custom_proxied/direct/blocked/records, note)"}, "put": map[string]any{"summary": "Update subscriber settings"}, "delete": map[string]any{"summary": "Delete subscriber"}},
			"/api/v2/clients/{id}/actions/{act}": map[string]any{"post": map[string]any{"summary": "reset-traffic | regenerate-uuid | regenerate-secret"}},
			"/api/v2/policies":                   map[string]any{"get": map[string]any{"summary": "List policy presets"}, "post": map[string]any{"summary": "Toggle policy preset"}},
			"/api/v2/cache/flush":                map[string]any{"post": map[string]any{"summary": "Flush DNS cache"}},
			"/api/v2/backup":                     map[string]any{"get": map[string]any{"summary": "Export encrypted .pgdnsbak backup"}},
			"/api/v2/backup/restore":             map[string]any{"post": map[string]any{"summary": "Restore encrypted .pgdnsbak backup"}},
			"/api/v2/update/check":               map[string]any{"get": map[string]any{"summary": "Check GitHub Releases for updates"}},
		},
	}
	httpx.WriteJSON(w, http.StatusOK, spec)
}

func (a *Router) handleDocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	base := "/" + a.settings.GetAdminPath()
	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PowerGamesDNS API Explorer</title>
<style>
body{margin:0;background:#070b14;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:24px}
.wrap{max-width:980px;margin:0 auto}
.card{background:#0f172a;border:1px solid #1e293b;border-radius:14px;padding:18px;margin-bottom:16px}
h1{margin:0 0 8px;color:#00f0ff}
input,select,textarea,button{background:#0b1220;color:#fff;border:1px solid #334155;border-radius:8px;padding:8px 12px;font-size:.9rem}
button{background:#00d2ff;color:#04101f;font-weight:700;cursor:pointer;border:none}
pre{background:#040812;border:1px solid #1e293b;border-radius:10px;padding:12px;overflow:auto;color:#7df9ff}
.ep{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
</style></head><body><div class="wrap">
<div class="card"><h1>⚡ PowerGamesDNS API Explorer (v2)</h1>
<p>Base URL: <code>%s</code> • <button type="button" onclick="loadSpec()" style="padding:4px 10px;font-size:.8rem">OpenAPI 3.0.3 Spec</button></p>
<div class="ep"><input id="apikey" type="password" placeholder="Master X-API-Key (optional when signed in)" style="min-width:300px">
<select id="method"><option>GET</option><option>POST</option><option>PATCH</option><option>DELETE</option></select>
<input id="path" value="/api/v2/status" style="min-width:280px">
<button onclick="sendReq()">Send</button></div>
<textarea id="body" rows="4" style="width:100%%" placeholder='{"name":"Player1","days":30}'></textarea>
<pre id="out">Response will appear here...</pre></div></div>
<script>
function authHeaders(){
  var h={};
  var k=document.getElementById('apikey').value.trim();
  var s=localStorage.getItem('pgdns_session')||'';
  if(k) h['X-API-Key']=k;
  if(s) h['Authorization']='Bearer '+s;
  return h;
}
async function loadSpec(){
  var r=await fetch('%s/api/v1/openapi.json',{headers:authHeaders()});
  document.getElementById('out').textContent='HTTP '+r.status+'\n\n'+(await r.text());
}
async function sendReq(){
  var m=document.getElementById('method').value, p=document.getElementById('path').value, b=document.getElementById('body').value;
  var opts={method:m,headers:authHeaders()};
  if(m!=='GET'&&m!=='HEAD'&&b.trim()){opts.headers['Content-Type']='application/json';opts.body=b;}
  var r=await fetch('%s'+p,opts);
  document.getElementById('out').textContent='HTTP '+r.status+'\n\n'+(await r.text());
}
</script></body></html>`, base, base, base)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(html))
	}
}
