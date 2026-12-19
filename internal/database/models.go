package database

import (
	"sync"
	"time"
)

// Client represents a PowerGamesDNS subscriber account.
type Client struct {
	ID                 string            `json:"id"`
	UUID               string            `json:"uuid"`
	Name               string            `json:"name"`
	Token              string            `json:"token"`
	AllowedIPs         []string          `json:"allowed_ips"`
	TrafficLimitGB     float64           `json:"traffic_limit_gb"`
	TrafficUsedBytes   uint64            `json:"traffic_used_bytes"`
	TrafficDownBytes   uint64            `json:"traffic_down_bytes,omitempty"`
	TrafficUpBytes     uint64            `json:"traffic_up_bytes,omitempty"`
	ExpiresAt          time.Time         `json:"expires_at"`
	CreatedAt          time.Time         `json:"created_at"`
	LastSeen           time.Time         `json:"last_seen"`
	TotalQueries       uint64            `json:"total_queries"`
	Enabled            bool              `json:"enabled"`
	Note               string            `json:"note"`
	PolicyMode         string            `json:"policy_mode,omitempty"` // "" / "inherit" (global + overrides) or "only" (allowlist)
	PolicyOverrides    map[string]bool   `json:"policy_overrides,omitempty"`
	CustomPolicies     []string          `json:"custom_policies,omitempty"`
	CustomProxied      []string          `json:"custom_proxied,omitempty"`
	CustomDirect       []string          `json:"custom_direct,omitempty"`
	CustomBlocked      []string          `json:"custom_blocked,omitempty"`
	CustomRecords      map[string]string `json:"custom_records,omitempty"`
	RegisterSecret     string            `json:"register_secret,omitempty"`
	SyncMode           string            `json:"sync_mode,omitempty"` // "secret" (default) or "one_tap"
	TrafficResetCycle  string            `json:"traffic_reset_cycle,omitempty"`
	TrafficResetAnchor time.Time         `json:"traffic_reset_anchor,omitempty"`
	TrafficResetCount  int               `json:"traffic_reset_count,omitempty"`
	TrafficPrevCycle   uint64            `json:"traffic_prev_cycle_bytes,omitempty"`
}

// Policy represents a persisted policy preset toggle or custom domain list.
type Policy struct {
	Key           string   `json:"key"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	Enabled       bool     `json:"enabled"`
	CustomDomains []string `json:"custom_domains,omitempty"`
}

// QueryLogItem is an in-memory telemetry record broadcast via SSE (never persisted to disk).
type QueryLogItem struct {
	ID          uint64    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	ClientIP    string    `json:"client_ip"`
	AccountName string    `json:"account_name"`
	Protocol    string    `json:"protocol"`
	Domain      string    `json:"domain"`
	RuleMatched string    `json:"rule_matched"`
	Action      string    `json:"action"`
	LatencyMs   float64   `json:"latency_ms"`
	Cached      bool      `json:"cached"`
}

// ServerSettings holds daemon-wide server, panel, and security parameters.
type ServerSettings struct {
	mu                 sync.RWMutex `json:"-"`
	PublicIP           string       `json:"public_ip"`
	BindHost           string       `json:"bind_host"`
	WebPort            int          `json:"web_port"`
	AdminUsername      string       `json:"admin_username"`
	AdminPassword      string       `json:"admin_password"`
	AdminPasswordWeak  bool         `json:"admin_password_weak,omitempty"`
	APIKey             string       `json:"api_key"`
	APIBind            string       `json:"api_bind"`
	AdminPath          string       `json:"admin_path"`
	SessionIdleMinutes int          `json:"session_idle_minutes"`
	TrustedProxyCIDRs  []string     `json:"trusted_proxy_cidrs,omitempty"`
}

// ServerSettingsSnapshot is a redacted, lock-free view of ServerSettings (omits AdminPassword).
type ServerSettingsSnapshot struct {
	PublicIP           string   `json:"public_ip"`
	BindHost           string   `json:"bind_host"`
	WebPort            int      `json:"web_port"`
	AdminUsername      string   `json:"admin_username"`
	AdminPasswordWeak  bool     `json:"admin_password_weak,omitempty"`
	APIKey             string   `json:"api_key,omitempty"`
	APIBind            string   `json:"api_bind"`
	AdminPath          string   `json:"admin_path"`
	SessionIdleMinutes int      `json:"session_idle_minutes"`
	TrustedProxyCIDRs  []string `json:"trusted_proxy_cidrs,omitempty"`
}

// DNSSettings configures DNS listeners, upstream racing, and cache bounds.
type DNSSettings struct {
	Enabled           bool     `json:"enabled"`
	Port              int      `json:"port"`
	DOTPort           int      `json:"dot_port"`
	DOHPort           int      `json:"doh_port"`
	Upstreams         []string `json:"upstreams"`
	RaceMode          string   `json:"race_mode"` // "hedged" (default), "race", "sequential"
	HedgeDelayMs      int      `json:"hedge_delay_ms"`
	CacheSize         int      `json:"cache_size"`
	CacheMinTTL       int      `json:"cache_min_ttl"`
	CacheMaxTTL       int      `json:"cache_max_ttl"`
	ServeStaleSeconds int      `json:"serve_stale_seconds"`
	QueryTimeoutMs    int      `json:"query_timeout_ms"`
	ECSClientIP       string   `json:"ecs_client_ip"`
}

// SNIProxySettings configures the non-MITM Layer-4 SNI/HTTP relay.
type SNIProxySettings struct {
	Enabled             bool   `json:"enabled"`
	HTTPPort            int    `json:"http_port"`
	HTTPSPort           int    `json:"https_port"`
	GameChatTLSPort     int    `json:"game_chat_tls_port"`
	GameChatXMPPPort    int    `json:"game_chat_xmpp_port"`
	RiotRTMPort         int    `json:"riot_rtm_port"`
	RiotPatcherPort     int    `json:"riot_patcher_port"`
	ExtraTLSPorts       []int  `json:"extra_tls_ports,omitempty"`
	ExtraPlainPorts     []int  `json:"extra_plain_ports,omitempty"`
	TimeoutSeconds      int    `json:"timeout_seconds"`
	EnableFragmentation bool   `json:"enable_fragmentation"`
	FragmentSize        int    `json:"fragment_size"`
	FragmentDelayMs     int    `json:"fragment_delay_ms"`
	OutboundSOCKS5      string `json:"outbound_socks5,omitempty"`
}

// TLSSettings governs certificates across Panel, DoT/DoH, and ACME HTTP-01.
type TLSSettings struct {
	mu           sync.RWMutex `json:"-"`
	AutoCert     bool         `json:"auto_cert"`
	Domain       string       `json:"domain"`
	DoTDomain    string       `json:"dot_domain"`
	Email        string       `json:"email"`
	CertPath     string       `json:"cert_file"`
	KeyPath      string       `json:"key_file"`
	PanelHTTPS   bool         `json:"panel_https"`
	RedirectPort int          `json:"redirect_port"`
}

// TLSSettingsSnapshot is a lock-free copy of TLSSettings.
type TLSSettingsSnapshot struct {
	AutoCert     bool   `json:"auto_cert"`
	Domain       string `json:"domain"`
	DoTDomain    string `json:"dot_domain"`
	Email        string `json:"email"`
	CertPath     string `json:"cert_file"`
	KeyPath      string `json:"key_file"`
	PanelHTTPS   bool   `json:"panel_https"`
	RedirectPort int    `json:"redirect_port"`
}

// SubscriptionSettings governs the public subscriber portal & dedicated listener.
type SubscriptionSettings struct {
	mu                  sync.RWMutex `json:"-"`
	Enabled             bool         `json:"enabled"`
	ListenIP            string       `json:"listen_ip"`
	Domain              string       `json:"domain"`
	Port                int          `json:"port"`
	URIPath             string       `json:"uri_path"`
	Title               string       `json:"title"`
	ThemeCSS            string       `json:"theme_css"`
	CertPath            string       `json:"cert_path"`
	KeyPath             string       `json:"key_path"`
	UsePanelCertificate bool         `json:"use_panel_certificate"`
	PortExplicit        bool         `json:"port_explicit"`
	DefaultSyncMode     string       `json:"default_sync_mode"` // "secret" or "one_tap"
}

// SubscriptionSnapshot is a lock-free copy of SubscriptionSettings.
type SubscriptionSnapshot struct {
	Enabled             bool   `json:"enabled"`
	ListenIP            string `json:"listen_ip"`
	Domain              string `json:"domain"`
	Port                int    `json:"port"`
	URIPath             string `json:"uri_path"`
	Title               string `json:"title"`
	ThemeCSS            string `json:"theme_css"`
	CertPath            string `json:"cert_path"`
	KeyPath             string `json:"key_path"`
	UsePanelCertificate bool   `json:"use_panel_certificate"`
	PortExplicit        bool   `json:"port_explicit"`
	DefaultSyncMode     string `json:"default_sync_mode"`
}

// AuthSettings configures TOTP 2FA and LDAP authentication.
type AuthSettings struct {
	mu               sync.RWMutex `json:"-"`
	TOTPEnabled      bool         `json:"totp_enabled"`
	TOTPSecret       string       `json:"totp_secret,omitempty"`
	TOTPPending      string       `json:"totp_pending,omitempty"`
	TOTPConfirmedAt  time.Time    `json:"totp_confirmed_at,omitempty"`
	LDAPEnabled      bool         `json:"ldap_enabled"`
	LDAPServerURL    string       `json:"ldap_server_url,omitempty"`
	LDAPBindDN       string       `json:"ldap_bind_dn,omitempty"`
	LDAPBindPassword string       `json:"ldap_bind_password,omitempty"`
	LDAPBaseDN       string       `json:"ldap_base_dn,omitempty"`
	LDAPUserAttr     string       `json:"ldap_user_attr,omitempty"`
	LDAPLoginMode    string       `json:"ldap_login_mode,omitempty"` // "local", "ldap", "both"
}

// AuthSnapshot omits sensitive secrets (TOTPSecret, LDAPBindPassword) for safe serialization.
type AuthSnapshot struct {
	TOTPEnabled     bool      `json:"totp_enabled"`
	TOTPPending     string    `json:"totp_pending,omitempty"`
	TOTPConfirmedAt time.Time `json:"totp_confirmed_at,omitempty"`
	LDAPEnabled     bool      `json:"ldap_enabled"`
	LDAPServerURL   string    `json:"ldap_server_url,omitempty"`
	LDAPBindDN      string    `json:"ldap_bind_dn,omitempty"`
	LDAPBaseDN      string    `json:"ldap_base_dn,omitempty"`
	LDAPUserAttr    string    `json:"ldap_user_attr,omitempty"`
	LDAPLoginMode   string    `json:"ldap_login_mode,omitempty"`
}

// AccessConfig stores access-control flags, DoH tokens, and QPS rate limits.
type AccessConfig struct {
	AllowAll     bool     `json:"allow_all"`
	AllowedIPs   []string `json:"allowed_ips"`
	BlockedIPs   []string `json:"blocked_ips"`
	DoHTokens    []string `json:"doh_tokens"`
	RateLimitQPS int      `json:"rate_limit_qps"`
}

// RuleSettings stores persisted global policy overrides and custom domain lists.
type RuleSettings struct {
	Overrides     map[string]bool   `json:"overrides,omitempty"`
	CustomProxied []string          `json:"custom_proxied,omitempty"`
	CustomBlocked []string          `json:"custom_blocked,omitempty"`
	CustomDirect  []string          `json:"custom_direct,omitempty"`
	CustomRecords map[string]string `json:"custom_records,omitempty"`
}
