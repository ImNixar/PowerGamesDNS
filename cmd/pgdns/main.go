package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/bootstrap"
	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/dns"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/core/proxy"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/service/acme"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
	internalWeb "github.com/ImNixar/PowerGamesDNS/internal/web"
)

const defaultPasswordPlaceholder = "CHANGE-ME-BEFORE-FIRST-RUN"

func main() {
	defaultDir := "."
	if info, err := os.Stat("/opt/powergamesdns"); err == nil && info.IsDir() {
		defaultDir = "/opt/powergamesdns"
	}

	dbFlag := flag.String("db", filepath.Join(defaultDir, "data.db"), "Path to BoltDB database")
	keyFlag := flag.String("key", filepath.Join(defaultDir, "master.key"), "Path to 32-byte master encryption key")
	cfgFlag := flag.String("config", filepath.Join(defaultDir, "config.json"), "Path to optional JSON configuration")
	hostFlag := flag.String("host", "", "Override bind host")
	dnsPortFlag := flag.Int("dns-port", 0, "Override DNS port")
	webPortFlag := flag.Int("web-port", 0, "Override Web panel port")
	pubIPFlag := flag.String("public-ip", "", "Override server public IPv4")
	daemonMode := flag.Bool("daemon", false, "Run headless daemon server")
	serverMode := flag.Bool("server", false, "Run headless server")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *versionFlag {
		fmt.Println(version.Display())
		return
	}

	handled, err := dispatchPreDBCommand(flag.Args(), *daemonMode, *serverMode, *cfgFlag)
	if handled {
		if err != nil {
			log.Fatalf("error: %v", err)
		}
		return
	}

	// Storage initialization guard
	pathState, err := bootstrap.ClassifyPaths(*dbFlag, *keyFlag)
	if err != nil {
		log.Fatalf("[BOOT] storage path error: %v", err)
	}
	if pathState == bootstrap.PathsFresh && !*daemonMode && !*serverMode {
		log.Fatalf("[BOOT] fresh database/master.key creation requires -daemon or -server")
	}

	keyBytes, keyCreated, err := crypto.LoadOrGenerateMasterKey(*keyFlag)
	if err != nil {
		log.Fatalf("[BOOT] master key error: %v", err)
	}
	cipher, err := crypto.NewCipher(keyBytes)
	if err != nil {
		log.Fatalf("[BOOT] cipher init failed: %v", err)
	}

	var db *database.DB
	if pathState == bootstrap.PathsFresh {
		db, err = database.Create(*dbFlag, cipher)
	} else {
		db, err = database.OpenExisting(*dbFlag, cipher)
	}
	if err != nil {
		log.Fatalf("[BOOT] database open failed: %v (if daemon is running, use `pgdns` or `pgdns status`)", err)
	}
	defer db.Close()

	if err := version.CheckDiskFile(filepath.Dir(*dbFlag)); err != nil {
		log.Printf("[WARN] %v", err)
	}
	for _, bak := range []string{*keyFlag + ".bak", *dbFlag + ".bak"} {
		if _, sErr := os.Stat(bak); sErr == nil {
			log.Printf("[SECURITY WARNING] backup artifact present beside live storage: %s", bak)
		}
	}

	// Layer 1: Built-in defaults
	genPass, err := crypto.RandomHex(12)
	if err != nil {
		log.Fatalf("[BOOT] generate password: %v", err)
	}
	genKey, err := crypto.GenerateAPIKey()
	if err != nil {
		log.Fatalf("[BOOT] generate API key: %v", err)
	}

	srvSettings := &database.ServerSettings{
		BindHost:           "0.0.0.0",
		WebPort:            8080,
		AdminUsername:      "admin",
		AdminPassword:      genPass,
		APIKey:             genKey,
		APIBind:            "127.0.0.1",
		SessionIdleMinutes: 15,
	}
	dnsSettings := &database.DNSSettings{
		Enabled:           true,
		Port:              53,
		DOTPort:           853,
		DOHPort:           8443,
		Upstreams:         []string{"1.1.1.1:53", "8.8.8.8:53", "tls://1.1.1.1:853", "9.9.9.9:53"},
		RaceMode:          "hedged",
		HedgeDelayMs:      40,
		CacheSize:         25000,
		CacheMinTTL:       60,
		CacheMaxTTL:       86400,
		ServeStaleSeconds: 30,
		QueryTimeoutMs:    2500,
	}
	sniSettings := &database.SNIProxySettings{
		Enabled:             true,
		HTTPPort:            80,
		HTTPSPort:           443,
		GameChatTLSPort:     5223,
		GameChatXMPPPort:    5222,
		RiotRTMPort:         2099,
		RiotPatcherPort:     8393,
		TimeoutSeconds:      120,
		EnableFragmentation: true,
		FragmentSize:        2,
		FragmentDelayMs:     5,
	}
	tlsSettings := &database.TLSSettings{}
	accessCfg := &database.AccessConfig{
		AllowAll:     false,
		RateLimitQPS: 200,
	}
	authSettings := &database.AuthSettings{}
	subSettings := &database.SubscriptionSettings{}

	// Layer 2: config.json overrides
	fileRules, err := applyConfigFile(*cfgFlag, srvSettings, dnsSettings, sniSettings, tlsSettings, accessCfg)
	if err != nil {
		log.Fatalf("[BOOT] parse config %s: %v", *cfgFlag, err)
	}

	// Layer 3: Persisted BoltDB settings override config.json
	var allowAllFlag bool
	hasAllowAll, err := db.SettingExists("allow_all")
	if err != nil {
		log.Fatalf("[BOOT] check allow_all: %v", err)
	}
	if err := bootstrap.LoadPresentSettings(db,
		bootstrap.SettingSpec{Key: "server", Target: srvSettings},
		bootstrap.SettingSpec{Key: "dns", Target: dnsSettings},
		bootstrap.SettingSpec{Key: "sniproxy", Target: sniSettings},
		bootstrap.SettingSpec{Key: "tls", Target: tlsSettings},
		bootstrap.SettingSpec{Key: "subscription", Target: subSettings},
		bootstrap.SettingSpec{Key: "auth", Target: authSettings},
		bootstrap.SettingSpec{Key: "access", Target: accessCfg},
	); err != nil {
		log.Fatalf("[BOOT] load persisted settings: %v", err)
	}
	if hasAllowAll {
		_, _ = db.GetSetting("allow_all", &allowAllFlag)
		accessCfg.AllowAll = allowAllFlag
	}

	// One-time whitelist-default migration
	if err := bootstrap.MigrateDefaultAllowAll(db); err != nil {
		log.Fatalf("[BOOT] whitelist migration failed: %v", err)
	}
	if _, err := db.GetSetting("allow_all", &allowAllFlag); err == nil {
		accessCfg.AllowAll = allowAllFlag
	}

	// Trusted proxies must be configured before listeners start.
	if err := netutil.SetTrustedProxies(srvSettings.TrustedProxyCIDRs); err != nil {
		log.Fatalf("[BOOT] invalid trusted_proxy_cidrs: %v", err)
	}

	// CLI flags override everything
	if *hostFlag != "" {
		srvSettings.BindHost = *hostFlag
	}
	if *dnsPortFlag > 0 {
		dnsSettings.Port = *dnsPortFlag
	}
	if *webPortFlag > 0 {
		srvSettings.WebPort = *webPortFlag
	}
	if *pubIPFlag != "" {
		srvSettings.PublicIP = *pubIPFlag
	}

	dirtyServer := false
	if srvSettings.AdminPassword == "" || srvSettings.AdminPassword == defaultPasswordPlaceholder {
		srvSettings.AdminPassword = genPass
		fmt.Printf("[PowerGamesDNS] Generated initial admin password: %s\n", genPass)
		dirtyServer = true
	}
	if !strings.HasPrefix(srvSettings.AdminPassword, "pbkdf2-sha256$") {
		weak := crypto.IsWeakPassword(srvSettings.AdminPassword, srvSettings.AdminUsername)
		hashed, hErr := crypto.HashPassword(srvSettings.AdminPassword)
		if hErr != nil {
			log.Fatalf("[BOOT] hash admin password: %v", hErr)
		}
		srvSettings.AdminPassword = hashed
		srvSettings.AdminPasswordWeak = weak
		dirtyServer = true
	}
	if srvSettings.APIKey == "" {
		srvSettings.APIKey = genKey
		dirtyServer = true
	}
	if !internalWeb.IsValidAdminPath(srvSettings.AdminPath) {
		ap, aErr := crypto.GenerateAdminPath()
		if aErr != nil {
			log.Fatalf("[BOOT] generate admin path: %v", aErr)
		}
		srvSettings.AdminPath = ap
		dirtyServer = true
	}
	if srvSettings.PublicIP == "" || srvSettings.PublicIP == "0.0.0.0" {
		if detected := detectPublicIP(); detected != "" {
			srvSettings.PublicIP = detected
			dirtyServer = true
		}
	}
	if dirtyServer {
		if err := db.SetSetting("server", srvSettings); err != nil {
			log.Fatalf("[BOOT] persist server settings: %v", err)
		}
	}
	_ = keyCreated

	subSettings, err = database.EnsureSubscriptionDefaults(db, srvSettings, tlsSettings)
	if err != nil {
		log.Fatalf("[BOOT] init subscription defaults: %v", err)
	}
	if !subSettings.Snapshot().PortExplicit && subSettings.Snapshot().UsePanelCertificate {
		_ = subSettings.Apply(db, func(s *database.SubscriptionSettings) {
			s.Port = srvSettings.GetWebPort()
		})
	}

	// Core Engine initialization
	dnsCache := cache.NewCache(dnsSettings.CacheSize, dnsSettings.CacheMinTTL, dnsSettings.CacheMaxTTL)
	dnsCache.SetStaleWindow(time.Duration(dnsSettings.ServeStaleSeconds) * time.Second)
	defer dnsCache.Close()

	m := matcher.NewMatcher()
	applyRulesFromConfig(m, fileRules)
	loadPersistedRules(db, m)

	pool := upstream.NewUpstreamPool(
		dnsSettings.Upstreams,
		time.Duration(dnsSettings.QueryTimeoutMs)*time.Millisecond,
		dnsSettings.RaceMode,
		time.Duration(dnsSettings.HedgeDelayMs)*time.Millisecond,
		dnsSettings.ECSClientIP,
	)
	go pool.BenchmarkAll()

	clientSvc, err := service.NewClientService(db, accessCfg.AllowAll)
	if err != nil {
		log.Fatalf("[BOOT] client service failed: %v", err)
	}

	sniSrv := proxy.NewServer(srvSettings.GetBindHost(), *sniSettings, clientSvc, clientSvc)
	var dnsHandler *dns.Handler
	statsSvc := service.NewStatsService(dnsCache, pool, sniSrv, func() uint64 {
		if dnsHandler == nil {
			return 0
		}
		return dnsHandler.RateLimitedCount()
	})
	statsSvc.SetClientSampler(clientSvc.SampleTrafficRates)
	defer statsSvc.Close()

	dnsHandler = dns.NewHandler(srvSettings.GetPublicIP(), m, dnsCache, pool, clientSvc, clientSvc, statsSvc, accessCfg.RateLimitQPS)
	dohHandler := dns.NewDoHHandler(dnsHandler)
	dohHandler.SetTokens(accessCfg.DoHTokens)

	sessions := service.NewSessionManager(24 * time.Hour)
	sessions.SetIdleTimeout(time.Duration(srvSettings.GetSessionIdleMinutes()) * time.Minute)
	defer sessions.Close()

	lockouts := service.NewLoginAttemptTracker(service.DefaultMaxFailedAttempts, service.DefaultLoginAttemptWindow)
	benchRunner := service.NewBenchmarkRunner(pool)

	certDir := filepath.Join(filepath.Dir(*dbFlag), "certs")
	var acmeState map[string]string
	_, _ = db.GetSetting("acme", &acmeState)
	acmeMgr, err := acme.NewManager(certDir, acmeState["account_key"])
	if err != nil {
		log.Fatalf("[BOOT] ACME manager init failed: %v", err)
	}
	sniSrv.SetChallengeResponder(acmeMgr)

	var dnsSrv *dns.Server
	webSrv := internalWeb.NewWebServer(internalWeb.WebDeps{
		DB:           db,
		Settings:     srvSettings,
		DNSCfg:       dnsSettings,
		TLSSettings:  tlsSettings,
		SubSettings:  subSettings,
		AuthSettings: authSettings,
		Clients:      clientSvc,
		Stats:        statsSvc,
		Matcher:      m,
		Cache:        dnsCache,
		Upstreams:    pool,
		Sessions:     sessions,
		LoginTracker: lockouts,
		BenchRunner:  benchRunner,
		ACMEMgr:      acmeMgr,
		CertDir:      certDir,
		DoHHandler:   dohHandler,
		DoHSetTokens: dohHandler.SetTokens,
		OnPublicIPChange: func(ip string) {
			dnsHandler.SetPublicIP(ip)
		},
		OnRateLimitChange: func(qps int) {
			dnsHandler.SetRateLimitQPS(qps)
		},
		DNSRebind: func(src dns.CertSource) error {
			if dnsSrv == nil {
				return nil
			}
			dnsSrv.SetDOTCertSource(src)
			return dnsSrv.RebindTLS()
		},
	})

	// Start SNI proxy FIRST so port 80 handles HTTP-01 challenges immediately.
	if err := sniSrv.Start(); err != nil {
		log.Fatalf("[BOOT] SNI proxy start failed: %v", err)
	}
	defer sniSrv.Stop()

	tlsCfg, _, _, tlsErr := service.LoadOrGenerateTLSConfig(tlsSettings.Snapshot(), certDir)
	if tlsErr != nil {
		log.Printf("[WARN] %v — starting DNS/DoT/DoH with temporary fallback TLS until ACME completes", tlsErr)
		tlsCfg, _, _, _ = service.LoadOrGenerateTLSConfig(database.TLSSettingsSnapshot{}, certDir)
	}

	// Optional dedicated DoT/DoH certificate
	if dotDom := tlsSettings.GetDoTDomain(); dotDom != "" {
		cPath := filepath.Join(certDir, dotDom+".crt")
		kPath := filepath.Join(certDir, dotDom+".key")
		if pair, pErr := tls.LoadX509KeyPair(cPath, kPath); pErr == nil {
			if tlsCfg != nil {
				tlsCfg = tlsCfg.Clone()
				tlsCfg.Certificates = []tls.Certificate{pair}
			}
		}
	}

	if dnsSettings.Enabled {
		dnsSrv = dns.NewServer(
			srvSettings.GetBindHost(),
			dnsSettings.Port,
			dnsSettings.DOTPort,
			dnsSettings.DOHPort,
			dnsHandler,
			tlsCfg,
			webSrv.BuildDoHHandler(),
		)
		if err := dnsSrv.Start(); err != nil {
			log.Fatalf("[BOOT] DNS server start failed: %v", err)
		}
		defer dnsSrv.Stop()
	}

	if err := webSrv.Start(); err != nil {
		log.Fatalf("[BOOT] Web server start failed: %v", err)
	}
	defer webSrv.Stop()

	webSrv.StartACMEIfNeeded()

	ctlOps := &daemonControl{
		db:           db,
		settings:     srvSettings,
		dnsCfg:       dnsSettings,
		sniCfg:       sniSettings,
		tlsSettings:  tlsSettings,
		subSettings:  subSettings,
		authSettings: authSettings,
		clients:      clientSvc,
		stats:        statsSvc,
		matcher:      m,
		cache:        dnsCache,
		bench:        benchRunner,
		sessions:     sessions,
		lockouts:     lockouts,
		verifyTOTP:   webSrv.VerifySingleUseTOTP,
	}
	ctlSrv, err := startDaemonControl(ctlOps)
	if err != nil {
		log.Fatalf("[BOOT] control socket failed: %v", err)
	}
	if ctlSrv != nil {
		defer ctlSrv.Shutdown()
	}

	stopExpiry := clientSvc.StartExpirationWatcher(time.Minute)
	defer stopExpiry()
	stopFlusher := clientSvc.StartTrafficFlusher(0)
	defer stopFlusher()
	stopACME := startACMERenewalLoop(db, acmeMgr, webSrv)
	defer stopACME()

	log.Printf("[BOOT] %s running (public_ip=%s, whitelist=%v)", version.Display(), srvSettings.GetPublicIP(), !clientSvc.IsAllowAll())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[SHUTDOWN] Signal received; draining listeners and flushing traffic...")
}

func detectPublicIP() string {
	endpoints := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
		"https://checkip.amazonaws.com",
	}
	client := &http.Client{Timeout: 4 * time.Second}
	for _, ep := range endpoints {
		resp, err := client.Get(ep)
		if err != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != 200 {
			continue
		}
		ip := strings.TrimSpace(string(raw))
		if norm, nErr := service.NormalizeAllowedIP(ip); nErr == nil {
			return norm
		}
	}
	return ""
}

func applyRulesFromConfig(m *matcher.Matcher, raw map[string]any) {
	if len(raw) == 0 {
		return
	}
	for k, name := range matcher.PresetRuleKeys {
		if v, ok := raw[k]; ok {
			if b, isBool := v.(bool); isBool {
				m.SetRuleEnabled(name, b)
			}
		}
	}
	toList := func(v any) []string {
		arr, ok := v.([]any)
		if !ok {
			return nil
		}
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	var recMap map[string]string
	if r, ok := raw["custom_records"].(map[string]any); ok {
		recMap = make(map[string]string, len(r))
		for k, v := range r {
			if s, ok := v.(string); ok {
				recMap[k] = s
			}
		}
	}
	m.SetCustomRules(toList(raw["custom_proxied"]), toList(raw["custom_blocked"]), toList(raw["custom_direct"]), recMap)
}

func loadPersistedRules(db *database.DB, m *matcher.Matcher) {
	if list, err := db.ListPolicies(); err == nil {
		for _, p := range list {
			if name, ok := matcher.PresetRuleKeys[p.Key]; ok {
				m.SetRuleEnabled(name, p.Enabled)
			}
		}
	}
	var rs database.RuleSettings
	if ok, err := db.GetSetting("rules", &rs); err == nil && ok {
		for k, en := range rs.Overrides {
			if name, ok := matcher.PresetRuleKeys[k]; ok {
				m.SetRuleEnabled(name, en)
			}
		}
		m.SetCustomRules(rs.CustomProxied, rs.CustomBlocked, rs.CustomDirect, rs.CustomRecords)
	}
}
