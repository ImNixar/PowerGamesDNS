package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/auth"
	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

func TestHiddenAdminLoginTOTPAndPortal(t *testing.T) {
	dir := t.TempDir()
	key, _, _ := crypto.LoadOrGenerateMasterKey(filepath.Join(dir, "master.key"))
	cipher, _ := crypto.NewCipher(key)
	db, err := database.Create(filepath.Join(dir, "data.db"), cipher)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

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

	cs, _ := service.NewClientService(db, false)
	c := cache.NewCache(100, 60, 3600)
	defer c.Close()
	m := matcher.NewMatcher()
	pool := upstream.NewUpstreamPool([]string{"1.1.1.1:53"}, time.Second, "hedged", 40*time.Millisecond, "")
	stats := service.NewStatsService(c, pool, nil, nil)
	defer stats.Close()
	sess := service.NewSessionManager(24 * time.Hour)
	defer sess.Close()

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

	h := ws.BuildHandler()

	// 1. Root serves landing page, unprefixed /api/stats returns 404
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

	// 2. Login succeeds and returns session token
	body := bytes.NewBufferString(`{"username":"admin","password":"StrongP@ssword123!"}`)
	req := httptest.NewRequest(http.MethodPost, "/"+adminPath+"/api/auth/login", body)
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

	// 3. Master API key cannot access dashboard-only /api/stats, but CAN access /api/v2/clients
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

	// 4. TOTP validation helper
	sec, _ := auth.GenerateTOTPSecret()
	_ = authSet.SetTOTPPending(db, sec)
	_ = authSet.ConfirmTOTP(db, time.Now())
	if authSet.GetTOTPSecret() != sec {
		t.Fatal("expected confirmed TOTP secret")
	}

	// 5. Subscriber Portal + .mobileconfig
	sub, err := cs.ProvisionClient(service.ProvisionRequest{Name: "Player1", Days: 10})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub/"+sub.Token+"/profile.mobileconfig", nil))
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("com.apple.dnsSettings.managed")) {
		t.Fatalf("expected .mobileconfig 200, got %d", rec.Code)
	}
}
