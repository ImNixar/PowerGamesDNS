package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/api"
	"github.com/ImNixar/PowerGamesDNS/internal/auth"
	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/dns"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/service/acme"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
	mdns "github.com/miekg/dns"
)

const (
	panelHeaderTimeout = 10 * time.Second
	panelIdleTimeout   = 60 * time.Second
	shutdownDeadline   = 3 * time.Second
)

var spaRoutes = map[string]bool{
	"/":          true,
	"/home":      true,
	"/dashboard": true,
	"/panel":     true,
	"/clients":   true,
	"/rules":     true,
	"/policy":    true,
	"/logs":      true,
	"/stream":    true,
	"/api":       true,
	"/settings":  true,
	"/guide":     true,
	"/connect":   true,
}

// WebServer manages the admin panel listener, optional HTTP->HTTPS redirector,
// isolated subscriber portal listener, and DoH surface router.
type WebServer struct {
	db                *database.DB
	settings          *database.ServerSettings
	dnsCfg            *database.DNSSettings
	tlsSettings       *database.TLSSettings
	subSettings       *database.SubscriptionSettings
	authSettings      *database.AuthSettings
	clients           *service.ClientService
	stats             *service.StatsService
	matcher           *matcher.Matcher
	cache             *cache.Cache
	upstreams         *upstream.UpstreamPool
	sessions          *service.SessionManager
	loginTracker      *service.LoginAttemptTracker
	benchRunner       *service.BenchmarkRunner
	acmeMgr           *acme.Manager
	certDir           string
	dohHandler        http.Handler
	dohSetTokens      func([]string)
	dnsRebind         func(dns.CertSource) error
	onPublicIPChange  func(string)
	onRateLimitChange func(int)
	ldapAuth          auth.LDAPAuthenticator

	static     *staticServer
	sseTickets *sseTicketStore
	totpGuard  *totpReplayGuard
	kdfGate    chan struct{}
	dnsMu      sync.Mutex

	certHolder    *certHolder
	dotHolderMu   sync.Mutex
	dotCertHolder *certHolder
	acmeRunning   atomic.Bool

	srvMu          sync.Mutex
	httpServer     *http.Server
	redirectServer *http.Server
	subListenMu    sync.Mutex
	subServer      *http.Server
	stopCtx        context.Context
	stopCancel     context.CancelFunc
}

// WebDeps bundles dependencies needed by WebServer.
type WebDeps struct {
	DB                *database.DB
	Settings          *database.ServerSettings
	DNSCfg            *database.DNSSettings
	TLSSettings       *database.TLSSettings
	SubSettings       *database.SubscriptionSettings
	AuthSettings      *database.AuthSettings
	Clients           *service.ClientService
	Stats             *service.StatsService
	Matcher           *matcher.Matcher
	Cache             *cache.Cache
	Upstreams         *upstream.UpstreamPool
	Sessions          *service.SessionManager
	LoginTracker      *service.LoginAttemptTracker
	BenchRunner       *service.BenchmarkRunner
	ACMEMgr           *acme.Manager
	CertDir           string
	DoHHandler        http.Handler
	DoHSetTokens      func([]string)
	DNSRebind         func(dns.CertSource) error
	OnPublicIPChange  func(string)
	OnRateLimitChange func(int)
}

// NewWebServer builds a fully wired WebServer.
func NewWebServer(d WebDeps) *WebServer {
	kdfSlots := runtime.NumCPU() / 2
	if kdfSlots < 1 {
		kdfSlots = 1
	} else if kdfSlots > 4 {
		kdfSlots = 4
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &WebServer{
		db:                d.DB,
		settings:          d.Settings,
		dnsCfg:            d.DNSCfg,
		tlsSettings:       d.TLSSettings,
		subSettings:       d.SubSettings,
		authSettings:      d.AuthSettings,
		clients:           d.Clients,
		stats:             d.Stats,
		matcher:           d.Matcher,
		cache:             d.Cache,
		upstreams:         d.Upstreams,
		sessions:          d.Sessions,
		loginTracker:      d.LoginTracker,
		benchRunner:       d.BenchRunner,
		acmeMgr:           d.ACMEMgr,
		certDir:           d.CertDir,
		dohHandler:        d.DoHHandler,
		dohSetTokens:      d.DoHSetTokens,
		dnsRebind:         d.DNSRebind,
		onPublicIPChange:  d.OnPublicIPChange,
		onRateLimitChange: d.OnRateLimitChange,
		ldapAuth:          auth.GoLDAPAuthenticator{},
		static:            newStaticServer(),
		sseTickets:        newSSETicketStore(),
		totpGuard:         newTOTPReplayGuard(),
		kdfGate:           make(chan struct{}, kdfSlots),
		stopCtx:           ctx,
		stopCancel:        cancel,
	}
}

func (ws *WebServer) adminPath() string {
	ap := ws.settings.GetAdminPath()
	if !IsValidAdminPath(ap) {
		if gen, err := crypto.GenerateAdminPath(); err == nil {
			ap = gen
		}
	}
	return ap
}

func (ws *WebServer) buildAdminMux() *http.ServeMux {
	mux := http.NewServeMux()

	// Auth
	mux.HandleFunc("/api/auth/login", ws.handleAuthLogin)
	mux.HandleFunc("/api/auth/logout", ws.handleAuthLogout)
	mux.HandleFunc("/api/auth/me", ws.requireAuth(ws.handleAuthMe))
	mux.HandleFunc("/api/auth/unlock", ws.requireAuthWithMasterKey(ws.handleAuthUnlock))
	mux.HandleFunc("/api/auth/sse-ticket", ws.requireAuth(ws.handleSSETicket))
	mux.HandleFunc("/api/auth/2fa/status", ws.requireAuth(ws.handle2FAStatus))
	mux.HandleFunc("/api/auth/2fa/setup", ws.requireAuth(ws.handle2FASetup))
	mux.HandleFunc("/api/auth/2fa/enable", ws.requireAuth(ws.handle2FAEnable))
	mux.HandleFunc("/api/auth/2fa/disable", ws.requireAuth(ws.handle2FADisable))
	mux.HandleFunc("/api/auth/ldap", ws.requireAuth(ws.handleLDAPSettings))

	// SSE Live Query Stream
	mux.HandleFunc("/events/stream", ws.requireAuthStream(ws.stats.ServeSSE))
	mux.HandleFunc("/api/stream/queries", ws.requireAuthStream(ws.stats.ServeSSE))

	// Dashboard Internal APIs (session-only)
	mux.HandleFunc("/api/config", ws.requireAuth(ws.handleConfig))
	mux.HandleFunc("/api/config/rules", ws.requireAuth(ws.handleConfigRules))
	mux.HandleFunc("/api/config/access", ws.requireAuth(ws.handleConfigAccess))
	mux.HandleFunc("/api/config/server", ws.requireAuth(ws.handleConfigServer))
	mux.HandleFunc("/api/policies", ws.requireAuth(ws.handleDashPolicies))
	mux.HandleFunc("/api/policies/test", ws.requireAuth(ws.handlePolicyTest))
	mux.HandleFunc("/api/cache/flush", ws.requireAuth(ws.handleDashFlushCache))

	mux.HandleFunc("/api/clients", ws.requireAuth(ws.handleDashClients))
	mux.HandleFunc("/api/clients/add", ws.requireAuth(ws.handleDashClientAdd))
	mux.HandleFunc("/api/clients/delete", ws.requireAuth(ws.handleDashClientDelete))
	mux.HandleFunc("/api/clients/toggle", ws.requireAuth(ws.handleDashClientToggle))
	mux.HandleFunc("/api/clients/renew", ws.requireAuth(ws.handleDashClientRenew))
	mux.HandleFunc("/api/clients/", ws.requireAuth(ws.handleDashClientSub))
	mux.HandleFunc("/api/access/mode", ws.requireAuth(ws.handleAccessMode))

	mux.HandleFunc("/api/stats", ws.requireAuth(ws.handleStats))
	mux.HandleFunc("/api/stats/bandwidth", ws.requireAuth(ws.handleStatsBandwidth))
	mux.HandleFunc("/api/upstreams/add", ws.requireAuth(ws.handleUpstreamsAdd))
	mux.HandleFunc("/api/upstreams/delete", ws.requireAuth(ws.handleUpstreamsDelete))
	mux.HandleFunc("/api/benchmark", ws.requireAuth(ws.handleBenchmark))
	mux.HandleFunc("/api/diagnostics/run", ws.requireAuth(ws.handleDiagnosticsRun))

	mux.HandleFunc("/api/settings", ws.requireAuth(ws.handleSettings))
	mux.HandleFunc("/api/settings/regenerate-api-key", ws.requireAuth(ws.handleRegenerateAPIKey))
	mux.HandleFunc("/api/settings/regenerate-admin-path", ws.requireAuth(ws.handleRegenerateAdminPath))
	mux.HandleFunc("/api/settings/subscription", ws.requireAuth(ws.handleSubscriptionSettings))
	mux.HandleFunc("/api/tls/issue", ws.requireAuth(ws.handleTLSIssue))
	mux.HandleFunc("/api/tls/acme/status", ws.requireAuth(ws.handleACMEStatus))

	// Backup, Restore & Update
	mux.HandleFunc("/api/backup/export", ws.requireAuth(ws.handleDashBackupExport))
	mux.HandleFunc("/api/backup/restore", ws.requireAuth(ws.handleDashBackupRestore))
	mux.HandleFunc("/api/update/check", ws.requireAuth(ws.handleDashUpdateCheck))

	// Versioned REST APIs (v1 deprecated + v2)
	apiRouter := api.NewRouter(
		ws.db,
		ws.settings,
		ws.clients,
		ws.stats,
		ws.matcher,
		ws.cache,
		ws.sessions,
		func(r *http.Request) error {
			if !ws.authSettings.IsTOTPEnabled() {
				return nil
			}
			return ws.VerifySingleUseTOTP(r.Header.Get("X-TOTP-Code"))
		},
	)
	apiRouter.Register(mux)

	return mux
}

// BuildHandler constructs the primary panel HTTP handler with hidden admin namespace isolation.
func (ws *WebServer) BuildHandler() http.Handler {
	inner := ws.buildAdminMux()

	return withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := cleanRequestPath(r.URL.Path)
		r.URL.Path = p

		if p == "/" {
			serveLandingPage(w, r)
			return
		}
		if strings.HasPrefix(p, "/sub/") || strings.HasPrefix(p, "/ip/") || strings.HasPrefix(p, "/api/sub/") {
			ws.handlePortalRouter(w, r)
			return
		}
		if p == "/dns-query" && ws.dohHandler != nil {
			ws.dohHandler.ServeHTTP(w, r)
			return
		}

		ap := ws.adminPath()
		prefix := "/" + ap
		if p == prefix || p == prefix+"/dash" {
			http.Redirect(w, r, prefix+"/dash/", http.StatusFound)
			return
		}
		if p == prefix+"/login" {
			ws.static.serveLogin(w, r, ap)
			return
		}
		if p == prefix+"/dash/login" {
			http.Redirect(w, r, prefix+"/login", http.StatusFound)
			return
		}

		if strings.HasPrefix(p, prefix+"/dash/") {
			sub := strings.TrimPrefix(p, prefix+"/dash")
			if sub == "" {
				sub = "/"
			}
			if spaRoutes[sub] {
				ws.static.serveIndex(w, r, ap)
				return
			}
			if ws.static.serveAsset(w, r, sub) {
				return
			}
			http.NotFound(w, r)
			return
		}

		if strings.HasPrefix(p, prefix+"/") {
			sub := strings.TrimPrefix(p, prefix)
			if ws.static.serveAsset(w, r, sub) {
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = sub
			inner.ServeHTTP(w, r2)
			return
		}

		http.NotFound(w, r)
	}))
}

// BuildDoHHandler builds the restricted DoH port (:8443) handler: ONLY /dns-query + public portal routes.
func (ws *WebServer) BuildDoHHandler() http.Handler {
	return withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := cleanRequestPath(r.URL.Path)
		r.URL.Path = p
		if p == "/dns-query" && ws.dohHandler != nil {
			ws.dohHandler.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(p, "/sub/") || strings.HasPrefix(p, "/ip/") || strings.HasPrefix(p, "/api/sub/") {
			ws.handlePortalRouter(w, r)
			return
		}
		http.NotFound(w, r)
	}))
}

func (ws *WebServer) subscriberSurface() http.Handler {
	return withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := cleanRequestPath(r.URL.Path)
		r.URL.Path = p
		if strings.HasPrefix(p, "/sub/") || strings.HasPrefix(p, "/ip/") || strings.HasPrefix(p, "/api/sub/") {
			ws.handlePortalRouter(w, r)
			return
		}
		http.NotFound(w, r)
	}))
}

func cleanRequestPath(p string) string {
	if p == "" {
		return "/"
	}
	trailing := strings.HasSuffix(p, "/") && p != "/"
	c := path.Clean("/" + p)
	if trailing && !strings.HasSuffix(c, "/") {
		c += "/"
	}
	return c
}

func (ws *WebServer) panelCertificatePair() (string, string, error) {
	tlsSnap := ws.tlsSettings.Snapshot()
	if tlsSnap.Domain == "" {
		return "", "", nil
	}
	if tlsSnap.CertPath != "" && tlsSnap.KeyPath != "" {
		if err := service.ValidateDomainCertificate(tlsSnap.CertPath, tlsSnap.KeyPath, tlsSnap.Domain); err == nil {
			return tlsSnap.CertPath, tlsSnap.KeyPath, nil
		}
	}
	cPath := filepath.Join(ws.certDir, tlsSnap.Domain+".crt")
	kPath := filepath.Join(ws.certDir, tlsSnap.Domain+".key")
	if err := service.ValidateDomainCertificate(cPath, kPath, tlsSnap.Domain); err != nil {
		return "", "", err
	}
	return cPath, kPath, nil
}

// Start binds the panel listener, optional HTTP redirector, and dedicated subscriber listener.
func (ws *WebServer) Start() error {
	tlsSnap := ws.tlsSettings.Snapshot()
	bindHost := ws.settings.GetBindHost()
	webPort := ws.settings.GetWebPort()
	if webPort <= 0 {
		webPort = 8080
	}

	var tlsCfg *tls.Config
	httpsMode := tlsSnap.Domain != ""
	if !httpsMode {
		// Fail-closed exposure: without a domain, panel binds loopback-only over HTTP.
		bindHost = "127.0.0.1"
	} else {
		if bindHost == "" || bindHost == "0.0.0.0" {
			bindHost = "::"
		}
		cPath, kPath, err := ws.panelCertificatePair()
		holder := newCertHolder(nil)
		if err != nil {
			if !tlsSnap.AutoCert {
				return fmt.Errorf("panel TLS required for domain %q: %w", tlsSnap.Domain, err)
			}
			_, fbCert, fbKey, fbErr := service.LoadOrGenerateTLSConfig(database.TLSSettingsSnapshot{}, ws.certDir)
			if fbErr != nil {
				return fmt.Errorf("panel TLS fallback failed for %q: %w", tlsSnap.Domain, fbErr)
			}
			if loadErr := holder.Load(fbCert, fbKey); loadErr != nil {
				return fmt.Errorf("load fallback certificate: %w", loadErr)
			}
			log.Printf("[WEB] domain %s pending ACME issuance; serving panel temporarily with fallback TLS until Let's Encrypt completes", tlsSnap.Domain)
		} else if err := holder.Load(cPath, kPath); err != nil {
			return fmt.Errorf("load panel certificate: %w", err)
		}
		ws.certHolder = holder
		tlsCfg = &tls.Config{
			GetCertificate: holder.GetCertificate,
			MinVersion:     tls.VersionTLS12,
		}
	}

	addr := net.JoinHostPort(bindHost, strconv.Itoa(webPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("panel listen %s: %w", addr, err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	srv := &http.Server{
		Handler:           ws.BuildHandler(),
		ReadHeaderTimeout: panelHeaderTimeout,
		WriteTimeout:      0, // keep SSE streams alive
		IdleTimeout:       panelIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ws.stopCtx },
	}

	ws.srvMu.Lock()
	ws.httpServer = srv
	ws.srvMu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[WEB] panel server stopped: %v", err)
		}
	}()

	if httpsMode && tlsSnap.RedirectPort > 0 && tlsSnap.RedirectPort != webPort {
		rAddr := net.JoinHostPort(bindHost, strconv.Itoa(tlsSnap.RedirectPort))
		if rLn, rErr := net.Listen("tcp", rAddr); rErr == nil {
			rSrv := &http.Server{
				Handler:           withSecurityHeaders(http.HandlerFunc(ws.handleHTTPSRedirect)),
				ReadHeaderTimeout: panelHeaderTimeout,
				IdleTimeout:       15 * time.Second,
			}
			ws.srvMu.Lock()
			ws.redirectServer = rSrv
			ws.srvMu.Unlock()
			go func() {
				_ = rSrv.Serve(rLn)
			}()
		}
	}

	if err := ws.rebindSubscriberListener(); err != nil {
		log.Printf("[WEB] subscriber portal listener warning: %v", err)
	}

	scheme := "http"
	host := "127.0.0.1"
	if httpsMode {
		scheme = "https"
		host = tlsSnap.Domain
	}
	log.Printf("[WEB] Admin Login URL: %s://%s:%d/%s/login", scheme, host, webPort, ws.adminPath())
	log.Printf("[WEB] Admin Dashboard: %s://%s:%d/%s/dash/", scheme, host, webPort, ws.adminPath())
	return nil
}

func (ws *WebServer) rebindSubscriberListener() error {
	ws.subListenMu.Lock()
	defer ws.subListenMu.Unlock()

	sub := ws.subSettings.Snapshot()
	webPort := ws.settings.GetWebPort()

	// Shut down old dedicated server if disabled or matching panel port.
	if !sub.Enabled || sub.Port <= 0 || sub.Port == webPort {
		if ws.subServer != nil {
			ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
			_ = ws.subServer.Shutdown(ctx)
			cancel()
			ws.subServer = nil
		}
		return nil
	}

	host := sub.ListenIP
	if host == "" || host == "0.0.0.0" {
		host = "::"
	}
	var tlsCfg *tls.Config
	if sub.Domain != "" || ws.tlsSettings.GetDomain() != "" {
		if err := ws.validateDistinctSubscriberCert(sub); err != nil {
			return err
		}
		var pair [2]string
		if !sub.UsePanelCertificate && sub.CertPath != "" && sub.KeyPath != "" {
			pair = [2]string{sub.CertPath, sub.KeyPath}
		} else {
			cPath, kPath, err := ws.panelCertificatePair()
			if err != nil {
				return err
			}
			pair = [2]string{cPath, kPath}
		}
		if pair[0] != "" && pair[1] != "" {
			cert, err := tls.LoadX509KeyPair(pair[0], pair[1])
			if err != nil {
				return err
			}
			tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(sub.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	nextSrv := &http.Server{
		Handler:           ws.subscriberSurface(),
		ReadHeaderTimeout: panelHeaderTimeout,
		IdleTimeout:       panelIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ws.stopCtx },
	}
	old := ws.subServer
	ws.subServer = nextSrv
	go func() {
		if err := nextSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[WEB] subscriber listener stopped: %v", err)
		}
	}()
	if old != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
		_ = old.Shutdown(ctx)
		cancel()
	}
	return nil
}

func (ws *WebServer) handleHTTPSRedirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	targetHost := ws.tlsSettings.GetDomain()
	if targetHost == "" {
		targetHost = SafeRedirectHost(r.Host)
	}
	if targetHost == "" {
		http.NotFound(w, r)
		return
	}
	if strings.Contains(targetHost, ":") {
		targetHost = "[" + targetHost + "]"
	}
	port := ws.settings.GetWebPort()
	dest := fmt.Sprintf("https://%s:%d%s", targetHost, port, r.URL.RequestURI())
	http.Redirect(w, r, dest, http.StatusTemporaryRedirect)
}

// Stop cancels active SSE streams and shuts down all web listeners.
func (ws *WebServer) Stop() {
	ws.stopCancel()
	ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
	defer cancel()

	ws.srvMu.Lock()
	h := ws.httpServer
	red := ws.redirectServer
	ws.httpServer = nil
	ws.redirectServer = nil
	ws.srvMu.Unlock()

	if h != nil {
		_ = h.Shutdown(ctx)
	}
	if red != nil {
		_ = red.Shutdown(ctx)
	}

	ws.subListenMu.Lock()
	sub := ws.subServer
	ws.subServer = nil
	ws.subListenMu.Unlock()
	if sub != nil {
		_ = sub.Shutdown(ctx)
	}
}

// --- Dashboard Internal Handlers ---

func (ws *WebServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	var rules database.RuleSettings
	_, _ = ws.db.GetSetting("rules", &rules)

	var access database.AccessConfig
	_, _ = ws.db.GetSetting("access", &access)
	access.AllowAll = ws.clients.IsAllowAll()

	var lockedIPs []string
	if ws.loginTracker != nil {
		lockedIPs = ws.loginTracker.LockedIPs()
	}

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"version":             version.Get(),
		"server":              ws.settings.Snapshot(),
		"dns":                 ws.dnsCfg,
		"tls":                 ws.tlsSettings.Snapshot(),
		"cert_info":           ws.inspectPanelCert(),
		"subscription":        ws.subSettings.Snapshot(),
		"subscription_origin": ws.subscriptionOrigin(),
		"auth":                ws.authSettings.Snapshot(),
		"access":              access,
		"locked_ips":          lockedIPs,
		"rules":               rules,
		"doh_url":             ws.dohURL(),
		"upstreams":           ws.upstreams.ListUpstreams(),
	})
}

func (ws *WebServer) inspectPanelCert() map[string]any {
	cPath, kPath, err := ws.panelCertificatePair()
	if err != nil || cPath == "" || kPath == "" {
		return map[string]any{"valid": false}
	}
	pair, err := tls.LoadX509KeyPair(cPath, kPath)
	if err != nil || len(pair.Certificate) == 0 {
		return map[string]any{"valid": false}
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return map[string]any{"valid": false}
	}
	daysLeft := int(time.Until(leaf.NotAfter).Hours() / 24)
	return map[string]any{
		"valid":     true,
		"subject":   leaf.Subject.CommonName,
		"issuer":    leaf.Issuer.CommonName,
		"not_after": leaf.NotAfter,
		"days_left": daysLeft,
		"dns_names": leaf.DNSNames,
	}
}

func (ws *WebServer) subscriptionOrigin() string {
	sub := ws.subSettings.Snapshot()
	host := strings.TrimSpace(sub.Domain)
	if host == "" {
		host = strings.TrimSpace(ws.tlsSettings.GetDomain())
	}
	scheme := "https"
	if host == "" {
		scheme = "http"
		host = strings.TrimSpace(ws.settings.GetPublicIP())
	}
	port := sub.Port
	if port <= 0 {
		port = ws.settings.GetWebPort()
	}
	if host == "" {
		return ""
	}
	if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
		return fmt.Sprintf("%s://%s", scheme, host)
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

func (ws *WebServer) handleConfigRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req database.RuleSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	var stored database.RuleSettings
	_, _ = ws.db.GetSetting("rules", &stored)
	if stored.Overrides == nil {
		stored.Overrides = make(map[string]bool)
	}
	for k, enabled := range req.Overrides {
		if name, ok := matcher.PresetRuleKeys[k]; ok {
			ws.matcher.SetRuleEnabled(name, enabled)
			_ = ws.db.SavePolicy(database.Policy{Key: k, Name: name, Enabled: enabled})
			stored.Overrides[k] = enabled
		}
	}
	if req.CustomProxied != nil {
		stored.CustomProxied = req.CustomProxied
	}
	if req.CustomBlocked != nil {
		stored.CustomBlocked = req.CustomBlocked
	}
	if req.CustomDirect != nil {
		stored.CustomDirect = req.CustomDirect
	}
	if req.CustomRecords != nil {
		stored.CustomRecords = req.CustomRecords
	}
	ws.matcher.SetCustomRules(stored.CustomProxied, stored.CustomBlocked, stored.CustomDirect, stored.CustomRecords)
	if err := ws.db.SetSetting("rules", stored); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ws.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "rules_updated"})
}

func (ws *WebServer) handleConfigAccess(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		var access database.AccessConfig
		_, _ = ws.db.GetSetting("access", &access)
		access.AllowAll = ws.clients.IsAllowAll()
		httpx.WriteJSON(w, http.StatusOK, access)
	case http.MethodPost:
		var req struct {
			DoHTokens    []string `json:"doh_tokens"`
			RateLimitQPS *int     `json:"rate_limit_qps"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		var access database.AccessConfig
		_, _ = ws.db.GetSetting("access", &access)
		access.DoHTokens = req.DoHTokens
		if req.RateLimitQPS != nil && *req.RateLimitQPS >= 0 {
			access.RateLimitQPS = *req.RateLimitQPS
		}
		if err := ws.db.SetSetting("access", access); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ws.dohSetTokens != nil {
			ws.dohSetTokens(access.DoHTokens)
		}
		if req.RateLimitQPS != nil && *req.RateLimitQPS >= 0 && ws.onRateLimitChange != nil {
			ws.onRateLimitChange(access.RateLimitQPS)
		}
		httpx.WriteJSON(w, http.StatusOK, access)
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) handleDashPolicies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		catalog := matcher.PolicyCatalog()
		items := make([]map[string]any, 0, len(catalog))
		for _, meta := range catalog {
			_, doms, act, _ := matcher.PresetDomains(meta.Key)
			if doms == nil {
				doms = []string{}
			}
			excl := matcher.PresetExclusions(meta.Name)
			if excl == nil {
				excl = []string{}
			}
			items = append(items, map[string]any{
				"key":          meta.Key,
				"name":         meta.Name,
				"category":     meta.Category,
				"description":  meta.Description,
				"action":       act,
				"domain_count": meta.DomainCount,
				"domains":      doms,
				"exclusions":   excl,
				"enabled":      ws.matcher.IsRuleEnabled(meta.Name),
			})
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"policies": items})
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
		ws.matcher.SetRuleEnabled(name, req.Enabled)
		_ = ws.db.SavePolicy(database.Policy{Key: req.Key, Name: name, Enabled: req.Enabled})
		var stored database.RuleSettings
		_, _ = ws.db.GetSetting("rules", &stored)
		if stored.Overrides == nil {
			stored.Overrides = make(map[string]bool)
		}
		stored.Overrides[req.Key] = req.Enabled
		_ = ws.db.SetSetting("rules", stored)
		ws.cache.Flush()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"key": req.Key, "name": name, "enabled": req.Enabled})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func isValidPolicyTestDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	if !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for i := 0; i < len(d); i++ {
		ch := d[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.'
		if !ok {
			return false
		}
	}
	return true
}

func (ws *WebServer) handlePolicyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Domain   string `json:"domain"`
		ClientID string `json:"client_id"`
		Probe    bool   `json:"probe"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	dom := matcher.NormalizeQueryDomain(req.Domain)
	if !isValidPolicyTestDomain(dom) {
		httpx.WriteJSONError(w, http.StatusBadRequest, "enter a valid domain name (e.g. auth.riotgames.com)")
		return
	}

	var clientPolicy matcher.ClientPolicy
	var clientRecs map[string]string
	clientName := ""
	if cid := strings.TrimSpace(req.ClientID); cid != "" {
		c, err := ws.db.GetClient(cid)
		if err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		clientPolicy = matcher.ClientPolicy{
			PolicyMode:      c.PolicyMode,
			AllowPolicies:   c.CustomPolicies,
			PolicyOverrides: c.PolicyOverrides,
			CustomProxied:   c.CustomProxied,
			CustomDirect:    c.CustomDirect,
			CustomBlocked:   c.CustomBlocked,
		}
		clientRecs = c.CustomRecords
		clientName = c.Name
	}

	ev := ws.matcher.EvaluateClientDetailed(dom, clientPolicy, clientRecs)
	if ev.MatchingPresets == nil {
		ev.MatchingPresets = []matcher.MatchingPreset{}
	}

	effectiveAnswer := "Upstream DNS (Direct)"
	switch ev.Action {
	case "CUSTOM_RECORD":
		effectiveAnswer = ev.CustomRecordIP
	case "PROXY":
		pub := strings.TrimSpace(ws.settings.GetPublicIP())
		if pub == "" {
			pub = "Gateway Public IP"
		}
		effectiveAnswer = pub + " (SNI Proxy Relay)"
	case "BLOCK":
		effectiveAnswer = "0.0.0.0 / :: (Sinkhole / NXDOMAIN)"
	}

	resp := map[string]any{
		"domain":           ev.Domain,
		"client_id":        strings.TrimSpace(req.ClientID),
		"client_name":      clientName,
		"action":           ev.Action,
		"matched_rule":     ev.MatchedRule,
		"matched_pattern":  ev.MatchedPattern,
		"custom_record_ip": ev.CustomRecordIP,
		"effective_answer": effectiveAnswer,
		"matching_presets": ev.MatchingPresets,
		"probed":           req.Probe,
	}

	if req.Probe && ws.upstreams != nil {
		q := new(mdns.Msg)
		q.SetQuestion(mdns.Fqdn(dom), mdns.TypeA)
		q.RecursionDesired = true

		start := time.Now()
		ans, uErr := ws.upstreams.Exchange(q)
		dnsMs := float64(int(float64(time.Since(start).Microseconds())/100.0)) / 10.0
		resp["upstream_rtt_ms"] = dnsMs
		if uErr != nil {
			resp["upstream_error"] = uErr.Error()
		} else if ans != nil {
			resp["upstream_rcode"] = mdns.RcodeToString[ans.Rcode]
			var ips []string
			var safeTarget string
			for _, rr := range ans.Answer {
				switch rec := rr.(type) {
				case *mdns.A:
					s := rec.A.String()
					ips = append(ips, s)
					if safeTarget == "" {
						if addr, pErr := netip.ParseAddr(s); pErr == nil && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
							safeTarget = s
						}
					}
				case *mdns.AAAA:
					s := rec.AAAA.String()
					ips = append(ips, s)
				}
			}
			resp["upstream_ips"] = ips
			if safeTarget != "" {
				tStart := time.Now()
				conn, tErr := net.DialTimeout("tcp", net.JoinHostPort(safeTarget, "443"), 2200*time.Millisecond)
				tMs := float64(int(float64(time.Since(tStart).Microseconds())/100.0)) / 10.0
				resp["sni_443_rtt_ms"] = tMs
				if tErr == nil {
					_ = conn.Close()
					resp["sni_443_reachable"] = true
				} else {
					resp["sni_443_reachable"] = false
					resp["sni_443_error"] = tErr.Error()
				}
			}
		}
	}

	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (ws *WebServer) handleDashFlushCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	ws.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "flushed"})
}

func (ws *WebServer) handleDashClients(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	views, err := ws.clients.ListClientViews(time.Now())
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"clients":   views,
		"allow_all": ws.clients.IsAllowAll(),
	})
}

func (ws *WebServer) handleDashClientAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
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
	c, err := ws.clients.ProvisionClient(service.ProvisionRequest{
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
	httpx.WriteJSON(w, http.StatusCreated, ws.clients.ViewClient(c, time.Now()))
}

func (ws *WebServer) handleDashClientDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		httpx.WriteMethodNotAllowed(w, "POST, DELETE")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ID == "" {
		req.ID = r.URL.Query().Get("id")
	}
	if err := ws.clients.DeleteClient(req.ID); err != nil {
		httpx.WriteClientError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (ws *WebServer) handleDashClientToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	c, err := ws.db.GetClient(req.ID)
	if err != nil {
		httpx.WriteClientError(w, err)
		return
	}
	c.Enabled = req.Enabled
	if err := ws.clients.SaveAndReload(*c); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(*c, time.Now()))
}

func (ws *WebServer) handleDashClientRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		ID   string `json:"id"`
		Days int    `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.Days <= 0 {
		httpx.WriteJSONError(w, http.StatusBadRequest, "days must be positive")
		return
	}
	c, err := ws.db.GetClient(req.ID)
	if err != nil {
		httpx.WriteClientError(w, err)
		return
	}
	base := time.Now()
	if c.ExpiresAt.After(base) {
		base = c.ExpiresAt
	}
	c.ExpiresAt = base.AddDate(0, 0, req.Days)
	c.Enabled = true
	if err := ws.clients.SaveAndReload(*c); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(*c, time.Now()))
}

func (ws *WebServer) handleDashClientSub(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/clients/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	if len(parts) == 2 {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		switch parts[1] {
		case "regenerate-uuid":
			c, err := ws.clients.RegenerateUUID(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(c, time.Now()))
			return
		case "regenerate-register-secret", "rotate-secret":
			c, err := ws.clients.RegenerateRegisterSecret(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(c, time.Now()))
			return
		case "reset-traffic":
			c, err := ws.clients.ResetTraffic(id)
			if err != nil {
				httpx.WriteClientError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(c, time.Now()))
			return
		}
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		c, err := ws.clients.LookupByID(id)
		if err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(*c, time.Now()))
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Name              *string            `json:"name"`
			UUID              *string            `json:"uuid"`
			AllowedIP         *string            `json:"allowed_ip"`
			AllowedIPs        *[]string          `json:"allowed_ips"`
			TrafficLimitGB    *float64           `json:"traffic_limit_gb"`
			TrafficResetCycle *string            `json:"traffic_reset_cycle"`
			PolicyMode        *string            `json:"policy_mode"`
			PolicyOverrides   *map[string]bool   `json:"policy_overrides"`
			CustomPolicies    *[]string          `json:"custom_policies"`
			CustomProxied     *[]string          `json:"custom_proxied"`
			CustomDirect      *[]string          `json:"custom_direct"`
			CustomBlocked     *[]string          `json:"custom_blocked"`
			CustomRecords     *map[string]string `json:"custom_records"`
			Note              *string            `json:"note"`
			Enabled           *bool              `json:"enabled"`
			SyncMode          *string            `json:"sync_mode"`
			Days              *int               `json:"days"`
			DaysToAdd         *int               `json:"days_to_add"`
			ExpiresAt         *time.Time         `json:"expires_at"`
			Lifetime          *bool              `json:"lifetime"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		updated, uErr := ws.clients.UpdateClient(id, service.UpdateClientRequest{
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
		httpx.WriteJSON(w, http.StatusOK, ws.clients.ViewClient(updated, time.Now()))
	case http.MethodDelete:
		if err := ws.clients.DeleteClient(id); err != nil {
			httpx.WriteClientError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, PUT, PATCH, DELETE")
	}
}

func (ws *WebServer) handleAccessMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		AllowAll bool `json:"allow_all"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if err := ws.clients.SetAllowAll(req.AllowAll); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]bool{"allow_all": req.AllowAll})
}

func (ws *WebServer) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, ws.stats.GetLiveStats())
}

func (ws *WebServer) handleStatsBandwidth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	live := ws.stats.GetLiveStats()
	gwDown := live.Proxy.BytesReceived
	gwUp := live.Proxy.BytesSent
	gwTotal := gwDown + gwUp

	views, err := ws.clients.ListClientViews(time.Now())
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var clientsDown, clientsUp, clientsUsed uint64
	for _, v := range views {
		clientsDown += v.TrafficDownBytes
		clientsUp += v.TrafficUpBytes
		clientsUsed += v.TrafficUsedBytes
	}

	type bwClientRow struct {
		ID            string   `json:"id"`
		Name          string   `json:"name"`
		Enabled       bool     `json:"enabled"`
		QuotaExceeded bool     `json:"quota_exceeded"`
		AllowedIPs    []string `json:"allowed_ips"`
		LimitGB       float64  `json:"traffic_limit_gb"`
		UsedBytes     uint64   `json:"traffic_used_bytes"`
		DownBytes     uint64   `json:"traffic_down_bytes"`
		UpBytes       uint64   `json:"traffic_up_bytes"`
		SpeedDownKBps float64  `json:"speed_down_kbps"`
		SpeedUpKBps   float64  `json:"speed_up_kbps"`
		SharePercent  float64  `json:"share_percent"`
		PrevCycle     uint64   `json:"prev_cycle_bytes"`
	}

	selectedID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	var selectedRow *bwClientRow
	rows := make([]bwClientRow, 0, len(views))
	for _, v := range views {
		var share float64
		if clientsUsed > 0 {
			share = float64(int(float64(v.TrafficUsedBytes)/float64(clientsUsed)*1000)) / 10.0
		}
		row := bwClientRow{
			ID:            v.ID,
			Name:          v.Name,
			Enabled:       v.Enabled,
			QuotaExceeded: v.QuotaExceeded,
			AllowedIPs:    v.AllowedIPs,
			LimitGB:       v.TrafficLimitGB,
			UsedBytes:     v.TrafficUsedBytes,
			DownBytes:     v.TrafficDownBytes,
			UpBytes:       v.TrafficUpBytes,
			SpeedDownKBps: v.SpeedDownKBps,
			SpeedUpKBps:   v.SpeedUpKBps,
			SharePercent:  share,
			PrevCycle:     v.TrafficPrevCycle,
		}
		if selectedID != "" && v.ID == selectedID {
			cp := row
			selectedRow = &cp
		}
		rows = append(rows, row)
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].UsedBytes != rows[j].UsedBytes {
			return rows[i].UsedBytes > rows[j].UsedBytes
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})

	if selectedID != "" && selectedRow == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "subscriber not found")
		return
	}

	sumDown := clientsDown
	if gwDown > sumDown {
		sumDown = gwDown
	}
	sumUp := clientsUp
	if gwUp > sumUp {
		sumUp = gwUp
	}
	sumTotal := clientsUsed
	if gwTotal > sumTotal {
		sumTotal = gwTotal
	}
	var legacyUnsplit uint64
	if sumTotal > sumDown+sumUp {
		legacyUnsplit = sumTotal - (sumDown + sumUp)
	}

	summary := map[string]any{
		"label":                    "All Users (DNS Gateway)",
		"down_bytes":               sumDown,
		"up_bytes":                 sumUp,
		"total_bytes":              sumTotal,
		"speed_down_kbps":          live.SpeedInKBps,
		"speed_up_kbps":            live.SpeedOutKBps,
		"limit_gb":                 0.0,
		"quota_exceeded":           false,
		"legacy_unsplit_bytes":     legacyUnsplit,
		"clients_total_used_bytes": clientsUsed,
	}
	if selectedRow != nil {
		var uLegacy uint64
		if selectedRow.UsedBytes > selectedRow.DownBytes+selectedRow.UpBytes {
			uLegacy = selectedRow.UsedBytes - (selectedRow.DownBytes + selectedRow.UpBytes)
		}
		summary = map[string]any{
			"label":                selectedRow.Name,
			"down_bytes":           selectedRow.DownBytes,
			"up_bytes":             selectedRow.UpBytes,
			"total_bytes":          selectedRow.UsedBytes,
			"speed_down_kbps":      selectedRow.SpeedDownKBps,
			"speed_up_kbps":        selectedRow.SpeedUpKBps,
			"limit_gb":             selectedRow.LimitGB,
			"quota_exceeded":       selectedRow.QuotaExceeded,
			"legacy_unsplit_bytes": uLegacy,
			"prev_cycle_bytes":     selectedRow.PrevCycle,
		}
	}

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"selected_client_id":       selectedID,
		"selected_client":          selectedRow,
		"gateway_down_bytes":       gwDown,
		"gateway_up_bytes":         gwUp,
		"gateway_total_bytes":      gwTotal,
		"gateway_speed_down_kbps":  live.SpeedInKBps,
		"gateway_speed_up_kbps":    live.SpeedOutKBps,
		"total_clients_down_bytes": clientsDown,
		"total_clients_up_bytes":   clientsUp,
		"total_clients_used_bytes": clientsUsed,
		"summary":                  summary,
		"clients":                  rows,
	})
}

func (ws *WebServer) handleUpstreamsAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	normAddr, ok := upstream.ValidateUpstream(req.Address)
	if !ok {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid upstream address (expected ip[:port], tcp://, tls://, or https://)")
		return
	}
	ws.dnsMu.Lock()
	defer ws.dnsMu.Unlock()
	list := append(ws.upstreams.ListUpstreams(), normAddr)
	ws.upstreams.SetUpstreams(list)
	ws.dnsCfg.Upstreams = ws.upstreams.ListUpstreams()
	_ = ws.db.SetSetting("dns", ws.dnsCfg)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"upstreams": ws.dnsCfg.Upstreams})
}

func (ws *WebServer) handleUpstreamsDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	ws.dnsMu.Lock()
	defer ws.dnsMu.Unlock()
	cur := ws.upstreams.ListUpstreams()
	var next []string
	for _, u := range cur {
		if u != req.Address {
			next = append(next, u)
		}
	}
	if len(next) == 0 {
		httpx.WriteJSONError(w, http.StatusBadRequest, "at least one upstream must remain")
		return
	}
	ws.upstreams.SetUpstreams(next)
	ws.dnsCfg.Upstreams = ws.upstreams.ListUpstreams()
	_ = ws.db.SetSetting("dns", ws.dnsCfg)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"upstreams": ws.dnsCfg.Upstreams})
}

func (ws *WebServer) handleBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	if !ws.benchRunner.Start() {
		httpx.WriteJSONError(w, http.StatusConflict, "benchmark already in progress")
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]string{"status": "benchmark_started"})
}

func (ws *WebServer) handleDiagnosticsRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	targets := []struct {
		Name string
		Addr string
	}{
		{"Riot Auth", "auth.riotgames.com:443"},
		{"Steam Store", "store.steampowered.com:443"},
		{"Epic API", "api.epicgames.dev:443"},
		{"Discord", "discord.com:443"},
		{"PSN", "ca.account.sony.com:443"},
		{"Xbox Live", "xboxlive.com:443"},
		{"OpenAI", "api.openai.com:443"},
		{"Cloudflare", "1.1.1.1:443"},
	}
	type item struct {
		Name      string  `json:"name"`
		Addr      string  `json:"addr"`
		Reachable bool    `json:"reachable"`
		LatencyMs float64 `json:"latency_ms"`
	}
	res := make([]item, len(targets))
	var wg sync.WaitGroup
	passed := 0
	var pMu sync.Mutex
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, name, addr string) {
			defer wg.Done()
			start := time.Now()
			c, err := net.DialTimeout("tcp", addr, 2500*time.Millisecond)
			if err != nil {
				res[idx] = item{Name: name, Addr: addr, Reachable: false}
				return
			}
			_ = c.Close()
			ms := float64(time.Since(start).Microseconds()) / 1000.0
			res[idx] = item{Name: name, Addr: addr, Reachable: true, LatencyMs: float64(int(ms*10)) / 10.0}
			pMu.Lock()
			passed++
			pMu.Unlock()
		}(i, tgt.Name, tgt.Addr)
	}
	wg.Wait()
	score := (passed * 100) / len(targets)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"score":   score,
		"passed":  passed,
		"total":   len(targets),
		"results": res,
	})
}

func (ws *WebServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		httpx.WriteJSON(w, http.StatusOK, ws.settings.Snapshot())
	case http.MethodPost:
		var req struct {
			PublicIP           *string `json:"public_ip"`
			APIBind            *string `json:"api_bind"`
			SessionIdleMinutes *int    `json:"session_idle_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		err := ws.settings.UpdateAndPersist(ws.db, func(s *database.ServerSettings) {
			if req.PublicIP != nil {
				s.PublicIP = strings.TrimSpace(*req.PublicIP)
			}
			if req.APIBind != nil {
				b := strings.TrimSpace(*req.APIBind)
				if b == "0.0.0.0" {
					s.APIBind = "0.0.0.0"
				} else {
					s.APIBind = "127.0.0.1"
				}
			}
			if req.SessionIdleMinutes != nil {
				m := *req.SessionIdleMinutes
				if m < 5 {
					m = 5
				}
				if m > 1440 {
					m = 1440
				}
				s.SessionIdleMinutes = m
			}
		})
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ws.sessions.SetIdleTimeout(time.Duration(ws.settings.GetSessionIdleMinutes()) * time.Minute)
		if req.PublicIP != nil && ws.onPublicIPChange != nil {
			ws.onPublicIPChange(ws.settings.GetPublicIP())
		}
		httpx.WriteJSON(w, http.StatusOK, ws.settings.Snapshot())
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) handleRegenerateAPIKey(w http.ResponseWriter, r *http.Request) {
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
	newKey, err := crypto.GenerateAPIKey()
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := ws.settings.UpdateAndPersist(ws.db, func(s *database.ServerSettings) {
		s.APIKey = newKey
	}); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"api_key": newKey})
}

func (ws *WebServer) handleRegenerateAdminPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.Confirm {
		httpx.WriteJSONError(w, http.StatusBadRequest, "confirm: true is required")
		return
	}
	nextPath, err := crypto.GenerateAdminPath()
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := ws.settings.UpdateAndPersist(ws.db, func(s *database.ServerSettings) {
		s.AdminPath = nextPath
	}); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ws.sessions.DeleteAll()
	httpx.WriteJSON(w, http.StatusOK, map[string]string{
		"admin_path": nextPath,
		"login_url":  "/" + nextPath + "/login",
	})
}

func (ws *WebServer) handleDashBackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	bundle, err := service.ExportEncryptedBackup(ws.db)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="powergamesdns-backup-%s.pgdnsbak"`, time.Now().UTC().Format("20060102-150405")))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(bundle)
	}
}

func (ws *WebServer) handleDashBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	bundle, err := io.ReadAll(r.Body)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	payload, err := service.ImportEncryptedBackup(ws.db, bundle)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = ws.clients.SetAllowAll(payload.AllowAll)
	_ = ws.clients.ReloadCache()
	if payload.Rules != nil {
		for k, en := range payload.Rules.Overrides {
			if name, ok := matcher.PresetRuleKeys[k]; ok {
				ws.matcher.SetRuleEnabled(name, en)
			}
		}
		ws.matcher.SetCustomRules(payload.Rules.CustomProxied, payload.Rules.CustomBlocked, payload.Rules.CustomDirect, payload.Rules.CustomRecords)
	}
	ws.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"status":           "restored",
		"clients_restored": len(payload.Clients),
		"policies_applied": len(payload.Policies),
	})
}

func (ws *WebServer) handleDashUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	res, err := service.CheckForUpdate(service.DefaultGitHubRepo)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
