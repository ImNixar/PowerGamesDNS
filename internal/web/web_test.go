package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/auth"
	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	webassets "github.com/ImNixar/PowerGamesDNS/web"
)

func newTestWebServer(t *testing.T) (*WebServer, string, string, *database.AuthSettings) {
	t.Helper()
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
	t.Cleanup(func() { _ = db.Close() })

	hash, _ := crypto.HashPassword("StrongP@ssword123!")
	apiKey, _ := crypto.GenerateAPIKey()
	adminPath, _ := crypto.GenerateAdminPath()

	srvSet := &database.ServerSettings{
		PublicIP:           "203.0.113.1",
		BindHost:           "127.0.0.1",
		WebPort:            8080,
		AdminUsername:      "admin",
		AdminPassword:      hash,
		APIKey:             apiKey,
		APIBind:            "127.0.0.1",
		AdminPath:          adminPath,
		SessionIdleMinutes: 15,
	}
	dnsSet := &database.DNSSettings{Port: 53, DOTPort: 853, DOHPort: 8443}
	tlsSet := &database.TLSSettings{}
	subSet, _ := database.EnsureSubscriptionDefaults(db, srvSet, tlsSet)
	authSet := &database.AuthSettings{}

	cs, err := service.NewClientService(db, false)
	if err != nil {
		t.Fatal(err)
	}
	c := cache.NewCache(100, 60, 3600)
	t.Cleanup(c.Close)
	m := matcher.NewMatcher()
	pool := upstream.NewUpstreamPool([]string{"1.1.1.1:53"}, time.Second, "hedged", 40*time.Millisecond, "")
	stats := service.NewStatsService(c, pool, nil, nil)
	stats.SetClientSampler(cs.SampleTrafficRates)
	t.Cleanup(stats.Close)
	sess := service.NewSessionManager(24 * time.Hour)
	t.Cleanup(sess.Close)

	ws := NewWebServer(WebDeps{
		DB:           db,
		Settings:     srvSet,
		DNSCfg:       dnsSet,
		TLSSettings:  tlsSet,
		SubSettings:  subSet,
		AuthSettings: authSet,
		Clients:      cs,
		Stats:        stats,
		Matcher:      m,
		Cache:        c,
		Upstreams:    pool,
		Sessions:     sess,
		LoginTracker: service.NewLoginAttemptTracker(3, 10*time.Minute),
		BenchRunner:  service.NewBenchmarkRunner(pool),
		CertDir:      filepath.Join(dir, "certs"),
	})
	return ws, adminPath, apiKey, authSet
}

func TestFrontendDOMIDsAndNoNativeDialogs(t *testing.T) {
	htmlBytes, err := webassets.StaticFS.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := webassets.StaticFS.ReadFile("js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	i18nBytes, err := webassets.StaticFS.ReadFile("js/i18n.js")
	if err != nil {
		t.Fatal(err)
	}

	htmlStr := string(htmlBytes)
	jsStr := string(jsBytes)

	if len(i18nBytes) == 0 {
		t.Fatal("i18n.js must not be empty")
	}
	for _, banned := range []string{"alert(", "confirm(", "prompt("} {
		if strings.Contains(jsStr, banned) {
			t.Fatalf("app.js must not use native %s dialogs", banned)
		}
	}

	re := regexp.MustCompile(`document\.getElementById\('([^']+)'\)`)
	matches := re.FindAllStringSubmatch(jsStr, -1)
	if len(matches) < 20 {
		t.Fatalf("expected many getElementById references, got %d", len(matches))
	}
	for _, m := range matches {
		id := m[1]
		if !strings.Contains(htmlStr, `id="`+id+`"`) {
			t.Fatalf("app.js references missing HTML element id=%q", id)
		}
	}
}

func TestHiddenAdminLoginTOTPAndPortal(t *testing.T) {
	ws, adminPath, apiKey, authSet := newTestWebServer(t)
	h := ws.BuildHandler()

	// Root landing & unprefixed 404
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("POWERGAMESDNS")) {
		t.Fatalf("unexpected landing page status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unprefixed /api/stats, got %d", rec.Code)
	}

	// Login
	req := httptest.NewRequest(http.MethodPost, "/"+adminPath+"/api/auth/login", bytes.NewBufferString(`{"username":"admin","password":"StrongP@ssword123!"}`))
	req.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected login 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if loginResp.Token == "" {
		t.Fatal("missing session token")
	}

	// Master key rejected on dashboard routes, accepted on API v2
	req = httptest.NewRequest(http.MethodGet, "/"+adminPath+"/api/stats", nil)
	req.Header.Set("X-API-Key", apiKey)
	req.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("master API key must be rejected on dashboard route, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/"+adminPath+"/api/v2/clients", nil)
	req.Header.Set("X-API-Key", apiKey)
	req.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("master API key should access /api/v2/clients, got %d", rec.Code)
	}

	// TOTP setup & confirm
	sec, _ := auth.GenerateTOTPSecret()
	_ = authSet.SetTOTPPending(ws.db, sec)
	_ = authSet.ConfirmTOTP(ws.db, time.Now())
	if authSet.GetTOTPSecret() != sec {
		t.Fatal("expected confirmed TOTP secret")
	}

	// Portal + mobileconfig
	sub, err := ws.clients.ProvisionClient(service.ProvisionRequest{Name: "Player1", Days: 10})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token+"/profile.mobileconfig", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("com.apple.dnsSettings.managed")) {
		t.Fatalf("expected .mobileconfig 200, got %d", rec.Code)
	}
}

func TestDashboardFullWorkflow(t *testing.T) {
	ws, adminPath, _, _ := newTestWebServer(t)
	h := ws.BuildHandler()

	doAuth := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/"+adminPath+path, bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Sign in
	loginRec := doAuth(http.MethodPost, "/api/auth/login", []byte(`{"username":"admin","password":"StrongP@ssword123!"}`))
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var lr struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)

	call := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/"+adminPath+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+lr.Token)
		req.RemoteAddr = "127.0.0.1:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Served SPA index & static assets have replaced __PGDNS_ADMIN_BASE__
	if rec := call(http.MethodGet, "/dash/", nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "__PGDNS_ADMIN_BASE__") {
		t.Fatalf("index.html failed token replacement: code=%d", rec.Code)
	}
	if rec := call(http.MethodGet, "/js/i18n.js", nil); rec.Code != http.StatusOK {
		t.Fatalf("i18n.js failed: %d", rec.Code)
	}
	if rec := call(http.MethodGet, "/js/app.js", nil); rec.Code != http.StatusOK {
		t.Fatalf("app.js failed: %d", rec.Code)
	}

	// 2. Policy toggle + preset contents + domain tester + custom rules preserves overrides!
	polListRec := call(http.MethodGet, "/api/policies", nil)
	if polListRec.Code != http.StatusOK || !strings.Contains(polListRec.Body.String(), "riotgames.com") {
		t.Fatalf("expected GET /api/policies to expose domains inside presets, got %d %s", polListRec.Code, polListRec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/policies", []byte(`{"key":"enable_downloads","enabled":true}`)); rec.Code != http.StatusOK {
		t.Fatalf("policy toggle failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"https://auth.riotgames.com/login","probe":false}`)); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"PROXY"`) || !strings.Contains(rec.Body.String(), `*.riotgames.com`) {
		t.Fatalf("policy tester failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"127.0.0.1","probe":false}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on IP literal in policy tester, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/config/rules", []byte(`{"custom_proxied":["custom.gg"]}`)); rec.Code != http.StatusOK {
		t.Fatalf("save custom rules failed: %d %s", rec.Code, rec.Body.String())
	}
	if !ws.matcher.IsRuleEnabled(matcher.RuleDownloads) {
		t.Fatal("saving custom_proxied should not erase policy toggle override")
	}

	// 3. Upstreams validation & CRUD
	if rec := call(http.MethodPost, "/api/upstreams/add", []byte(`{"address":"not a valid host!"}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid upstream, got %d", rec.Code)
	}
	if rec := call(http.MethodPost, "/api/upstreams/add", []byte(`{"address":"https://dns.google/dns-query"}`)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DoH upstream add, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/upstreams/delete", []byte(`{"address":"https://dns.google/dns-query"}`)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on upstream delete, got %d", rec.Code)
	}

	// 4. Client Add + Edit + Rotate Secret + Backup Export/Restore
	addRec := call(http.MethodPost, "/api/clients/add", []byte(`{"name":"TestPlayer","days":15,"allowed_ips":["198.51.100.1"],"sync_mode":"secret"}`))
	if addRec.Code != http.StatusCreated {
		t.Fatalf("add client failed: %d %s", addRec.Code, addRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(addRec.Body.Bytes(), &created)

	editRec := call(http.MethodPut, "/api/clients/"+created.ID, []byte(`{"name":"UpdatedPlayer","allowed_ips":["198.51.100.0/24"],"sync_mode":"one_tap","custom_records":{"lan.box":"10.0.0.9"}}`))
	if editRec.Code != http.StatusOK {
		t.Fatalf("edit client failed: %d %s", editRec.Code, editRec.Body.String())
	}
	if rec := call(http.MethodPost, "/api/clients/"+created.ID+"/regenerate-register-secret", nil); rec.Code != http.StatusOK {
		t.Fatalf("rotate secret failed: %d", rec.Code)
	}

	bakRec := call(http.MethodGet, "/api/backup/export", nil)
	if bakRec.Code != http.StatusOK || bakRec.Body.Len() == 0 {
		t.Fatalf("backup export failed: %d", bakRec.Code)
	}
	if rec := call(http.MethodPost, "/api/backup/restore", bakRec.Body.Bytes()); rec.Code != http.StatusOK {
		t.Fatalf("backup restore failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Subscription settings
	if rec := call(http.MethodPost, "/api/settings/subscription", []byte(`{"enabled":true,"title":"My Portal","port":0,"default_sync_mode":"one_tap"}`)); rec.Code != http.StatusOK {
		t.Fatalf("subscription settings failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. SSE ticket
	if rec := call(http.MethodPost, "/api/auth/sse-ticket", nil); rec.Code != http.StatusOK {
		t.Fatalf("sse-ticket failed: %d", rec.Code)
	}

	// 7. Interactive API Explorer (/api/v1/docs) & OpenAPI spec via remote IP + session vs X-API-Key
	if rec := doAuth(http.MethodGet, "/api/v1/docs", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "API Explorer") {
		t.Fatalf("expected API docs HTML 200, got %d", rec.Code)
	}
	remoteKeyReq := httptest.NewRequest(http.MethodGet, "/"+adminPath+"/api/v2/status", nil)
	remoteKeyReq.RemoteAddr = "198.51.100.55:1234"
	remoteKeyReq.Header.Set("X-API-Key", ws.settings.GetAPIKey())
	remoteKeyRec := httptest.NewRecorder()
	h.ServeHTTP(remoteKeyRec, remoteKeyReq)
	if remoteKeyRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for remote X-API-Key when api_bind=127.0.0.1, got %d", remoteKeyRec.Code)
	}

	remoteSessReq := httptest.NewRequest(http.MethodGet, "/"+adminPath+"/api/v2/status", nil)
	remoteSessReq.RemoteAddr = "198.51.100.55:1234"
	remoteSessReq.Header.Set("Authorization", "Bearer "+lr.Token)
	remoteSessRec := httptest.NewRecorder()
	h.ServeHTTP(remoteSessRec, remoteSessReq)
	if remoteSessRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated dashboard session on /api/v2/status, got %d %s", remoteSessRec.Code, remoteSessRec.Body.String())
	}

	remoteSpecReq := httptest.NewRequest(http.MethodGet, "/"+adminPath+"/api/v1/openapi.json", nil)
	remoteSpecReq.RemoteAddr = "198.51.100.55:1234"
	remoteSpecReq.Header.Set("Authorization", "Bearer "+lr.Token)
	remoteSpecRec := httptest.NewRecorder()
	h.ServeHTTP(remoteSpecRec, remoteSpecReq)
	if remoteSpecRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authenticated dashboard session on /api/v1/openapi.json, got %d", remoteSpecRec.Code)
	}

	// 8. Per-client custom smart policies & every user setting configurable via Web, v1, and v2 APIs
	if rec := call(http.MethodPost, "/api/policies", []byte(`{"key":"enable_downloads","enabled":false}`)); rec.Code != http.StatusOK {
		t.Fatalf("disable global downloads failed: %d", rec.Code)
	}

	apiKey := ws.settings.GetAPIKey()
	callV2 := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/"+adminPath+path, bytes.NewReader(body))
		req.Header.Set("X-API-Key", apiKey)
		req.RemoteAddr = "127.0.0.1:5555"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	v2CreateBody := []byte(`{
		"display_name":"VIPDownloader",
		"days":30,
		"allowed_ips":["198.51.100.77"],
		"enabled":true,
		"quota_limit_gb":50,
		"quota_reset_cycle":"monthly",
		"policy_mode":"inherit",
		"policy_overrides":{"enable_downloads":true,"enable_spotify":false},
		"custom_proxied":["*.private-vip.gg"],
		"custom_direct":["direct-only.epicgames.com"],
		"custom_blocked":["sinkhole.test"],
		"custom_records":{"vip.lan":"10.0.0.8"},
		"sync_mode":"one_tap",
		"note":"full settings via v2"
	}`)
	v2Add := callV2(http.MethodPost, "/api/v2/clients", v2CreateBody)
	if v2Add.Code != http.StatusCreated {
		t.Fatalf("v2 create client failed: %d %s", v2Add.Code, v2Add.Body.String())
	}
	var vipResp struct {
		ID              string            `json:"id"`
		PolicyMode      string            `json:"policy_mode"`
		PolicyOverrides map[string]bool   `json:"policy_overrides"`
		CustomProxied   []string          `json:"custom_proxied"`
		CustomRecords   map[string]string `json:"custom_records"`
	}
	_ = json.Unmarshal(v2Add.Body.Bytes(), &vipResp)
	if vipResp.PolicyMode != "inherit" || !vipResp.PolicyOverrides["enable_downloads"] || vipResp.PolicyOverrides["enable_spotify"] || len(vipResp.CustomProxied) != 1 || vipResp.CustomRecords["vip.lan"] != "10.0.0.8" {
		t.Fatalf("unexpected v2 client DTO: %+v", vipResp)
	}

	stdAdd := call(http.MethodPost, "/api/clients/add", []byte(`{"name":"RegularUser","days":30,"policy_mode":"inherit"}`))
	if stdAdd.Code != http.StatusCreated {
		t.Fatalf("add standard user failed: %d %s", stdAdd.Code, stdAdd.Body.String())
	}
	var stdResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(stdAdd.Body.Bytes(), &stdResp)

	// Verify VIP downloads -> PROXY while Standard user stays DIRECT!
	vipDL := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"lancache.steamcontent.com","client_id":"`+vipResp.ID+`","probe":false}`))
	if vipDL.Code != http.StatusOK || !strings.Contains(vipDL.Body.String(), `"PROXY"`) {
		t.Fatalf("expected VIP downloads -> PROXY, got %d %s", vipDL.Code, vipDL.Body.String())
	}
	stdDL := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"lancache.steamcontent.com","client_id":"`+stdResp.ID+`","probe":false}`))
	if stdDL.Code != http.StatusOK || !strings.Contains(stdDL.Body.String(), `"DIRECT"`) {
		t.Fatalf("expected standard user downloads -> DIRECT, got %d %s", stdDL.Code, stdDL.Body.String())
	}
	vipCustProxy := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"play.private-vip.gg","client_id":"`+vipResp.ID+`","probe":false}`))
	if vipCustProxy.Code != http.StatusOK || !strings.Contains(vipCustProxy.Body.String(), `Client Custom Proxy`) {
		t.Fatalf("expected VIP custom proxy match, got %d %s", vipCustProxy.Code, vipCustProxy.Body.String())
	}
	vipCustBlk := call(http.MethodPost, "/api/policies/test", []byte(`{"domain":"sinkhole.test","client_id":"`+vipResp.ID+`","probe":false}`))
	if vipCustBlk.Code != http.StatusOK || !strings.Contains(vipCustBlk.Body.String(), `"BLOCK"`) {
		t.Fatalf("expected VIP custom block match, got %d %s", vipCustBlk.Code, vipCustBlk.Body.String())
	}

	// Patch every setting via v2 API (lifetime, allowlist mode, quota, sync, enabled, overrides, custom lists)
	v2Patch := callV2(http.MethodPatch, "/api/v2/clients/"+vipResp.ID, []byte(`{
		"lifetime":true,
		"enabled":false,
		"quota_limit_gb":100,
		"quota_reset_cycle":"weekly",
		"policy_mode":"only",
		"policy_ids":["enable_riot","enable_downloads"],
		"policy_overrides":{},
		"custom_proxied":["v2-updated.gg"],
		"note":"patched via v2"
	}`))
	if v2Patch.Code != http.StatusOK || !strings.Contains(v2Patch.Body.String(), `"policy_mode":"only"`) || !strings.Contains(v2Patch.Body.String(), `"enabled":false`) {
		t.Fatalf("v2 patch client failed: %d %s", v2Patch.Code, v2Patch.Body.String())
	}

	// Also verify v1 client update + unknown preset key validation (400 Bad Request)
	if bad := callV2(http.MethodPatch, "/api/v2/clients/"+vipResp.ID, []byte(`{"policy_overrides":{"nonexistent_preset":true}}`)); bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown policy override key, got %d %s", bad.Code, bad.Body.String())
	}
	if v1Put := callV2(http.MethodPut, "/api/v1/clients/"+vipResp.ID, []byte(`{"enabled":true,"policy_mode":"inherit","custom_blocked":["v1-blk.test"]}`)); v1Put.Code != http.StatusOK {
		t.Fatalf("v1 put failed: %d %s", v1Put.Code, v1Put.Body.String())
	}
}

func TestBandwidthStatsAndUserFilter(t *testing.T) {
	ws, adminPath, _, _ := newTestWebServer(t)
	h := ws.BuildHandler()

	loginReq := httptest.NewRequest(http.MethodPost, "/"+adminPath+"/api/auth/login", bytes.NewReader([]byte(`{"username":"admin","password":"StrongP@ssword123!"}`)))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var lr struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &lr)

	call := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/"+adminPath+path, nil)
		req.Header.Set("Authorization", "Bearer "+lr.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	alice, err := ws.clients.ProvisionClient(service.ProvisionRequest{Name: "Alice", Days: 30, TrafficLimitGB: 10})
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ws.clients.ProvisionClient(service.ProvisionRequest{Name: "Bob", Days: 30})
	if err != nil {
		t.Fatal(err)
	}

	// Alice: 300 KiB down / 100 KiB up (75% share); Bob: 60 KiB down / 40 KiB up (25% share)
	ws.clients.AddTrafficDirection(alice.ID, 300<<10, 100<<10)
	ws.clients.AddTrafficDirection(bob.ID, 60<<10, 40<<10)
	ws.clients.SampleTrafficRates(1.0)
	if err := ws.clients.FlushTraffic(); err != nil {
		t.Fatal(err)
	}

	allRec := call("/api/stats/bandwidth")
	if allRec.Code != http.StatusOK {
		t.Fatalf("bandwidth overview failed: %d %s", allRec.Code, allRec.Body.String())
	}
	var allResp struct {
		Summary struct {
			DownBytes  uint64 `json:"down_bytes"`
			UpBytes    uint64 `json:"up_bytes"`
			TotalBytes uint64 `json:"total_bytes"`
		} `json:"summary"`
		Clients []struct {
			ID            string  `json:"id"`
			Name          string  `json:"name"`
			DownBytes     uint64  `json:"traffic_down_bytes"`
			UpBytes       uint64  `json:"traffic_up_bytes"`
			UsedBytes     uint64  `json:"traffic_used_bytes"`
			SpeedDownKBps float64 `json:"speed_down_kbps"`
			SpeedUpKBps   float64 `json:"speed_up_kbps"`
			SharePercent  float64 `json:"share_percent"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(allRec.Body.Bytes(), &allResp); err != nil {
		t.Fatal(err)
	}
	if allResp.Summary.DownBytes != 360<<10 || allResp.Summary.UpBytes != 140<<10 || allResp.Summary.TotalBytes != 500<<10 {
		t.Fatalf("unexpected combined summary: %+v", allResp.Summary)
	}
	if len(allResp.Clients) != 2 || allResp.Clients[0].Name != "Alice" || allResp.Clients[0].SharePercent != 80.0 || allResp.Clients[1].SharePercent != 20.0 {
		t.Fatalf("unexpected sorted client breakdown: %+v", allResp.Clients)
	}

	// Filtered by Alice
	aliceRec := call("/api/stats/bandwidth?client_id=" + alice.ID)
	if aliceRec.Code != http.StatusOK {
		t.Fatalf("alice bandwidth failed: %d %s", aliceRec.Code, aliceRec.Body.String())
	}
	var aliceResp struct {
		SelectedClientID string `json:"selected_client_id"`
		Summary          struct {
			Label         string  `json:"label"`
			DownBytes     uint64  `json:"down_bytes"`
			UpBytes       uint64  `json:"up_bytes"`
			TotalBytes    uint64  `json:"total_bytes"`
			SpeedDownKBps float64 `json:"speed_down_kbps"`
			SpeedUpKBps   float64 `json:"speed_up_kbps"`
			LimitGB       float64 `json:"limit_gb"`
		} `json:"summary"`
	}
	_ = json.Unmarshal(aliceRec.Body.Bytes(), &aliceResp)
	if aliceResp.SelectedClientID != alice.ID || aliceResp.Summary.DownBytes != 300<<10 || aliceResp.Summary.UpBytes != 100<<10 ||
		aliceResp.Summary.SpeedDownKBps != 300.0 || aliceResp.Summary.SpeedUpKBps != 100.0 || aliceResp.Summary.LimitGB != 10 {
		t.Fatalf("unexpected alice filtered summary: %+v", aliceResp)
	}

	// Unknown subscriber returns 404
	if miss := call("/api/stats/bandwidth?client_id=missing-id"); miss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown client_id, got %d %s", miss.Code, miss.Body.String())
	}
}
