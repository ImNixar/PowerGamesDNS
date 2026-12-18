package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

type fileConfig struct {
	Server struct {
		PublicIP          string   `json:"public_ip"`
		BindHost          string   `json:"bind_host"`
		WebPort           int      `json:"web_port"`
		AdminUsername     string   `json:"admin_username"`
		AdminPassword     string   `json:"admin_password"`
		APIKey            string   `json:"api_key"`
		APIBind           string   `json:"api_bind"`
		TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs"`
	} `json:"server"`
	DNS struct {
		Enabled           *bool    `json:"enabled"`
		Port              int      `json:"port"`
		DOTPort           int      `json:"dot_port"`
		DOHPort           int      `json:"doh_port"`
		Upstreams         []string `json:"upstreams"`
		RaceMode          string   `json:"race_mode"`
		HedgeDelayMs      int      `json:"hedge_delay_ms"`
		CacheSize         int      `json:"cache_size"`
		CacheMinTTL       int      `json:"cache_min_ttl"`
		CacheMaxTTL       int      `json:"cache_max_ttl"`
		ServeStaleSeconds int      `json:"serve_stale_seconds"`
		QueryTimeoutMs    int      `json:"query_timeout_ms"`
		ECSClientIP       string   `json:"ecs_client_ip"`
	} `json:"dns"`
	SNIProxy *struct {
		Enabled             *bool  `json:"enabled"`
		HTTPPort            int    `json:"http_port"`
		HTTPSPort           int    `json:"https_port"`
		GameChatTLSPort     int    `json:"game_chat_tls_port"`
		GameChatXMPPPort    int    `json:"game_chat_xmpp_port"`
		RiotRTMPort         int    `json:"riot_rtm_port"`
		RiotPatcherPort     int    `json:"riot_patcher_port"`
		ExtraTLSPorts       []int  `json:"extra_tls_ports"`
		ExtraPlainPorts     []int  `json:"extra_plain_ports"`
		TimeoutSeconds      int    `json:"timeout_seconds"`
		EnableFragmentation *bool  `json:"enable_fragmentation"`
		FragmentSize        int    `json:"fragment_size"`
		FragmentDelayMs     int    `json:"fragment_delay_ms"`
		OutboundSOCKS5      string `json:"outbound_socks5"`
	} `json:"sniproxy"`
	Access struct {
		AllowAll     *bool    `json:"allow_all"`
		AllowedIPs   []string `json:"allowed_ips"`
		BlockedIPs   []string `json:"blocked_ips"`
		DoHTokens    []string `json:"doh_tokens"`
		RateLimitQPS *int     `json:"rate_limit_qps"`
	} `json:"access"`
	TLS struct {
		AutoCert     *bool  `json:"auto_cert"`
		Domain       string `json:"domain"`
		DoTDomain    string `json:"dot_domain"`
		Email        string `json:"email"`
		CertFile     string `json:"cert_file"`
		KeyFile      string `json:"key_file"`
		RedirectPort int    `json:"redirect_port"`
	} `json:"tls"`
	Rules map[string]any `json:"rules"`
}

func applyConfigFile(
	path string,
	srv *database.ServerSettings,
	dnsCfg *database.DNSSettings,
	sniCfg *database.SNIProxySettings,
	tlsCfg *database.TLSSettings,
	accessCfg *database.AccessConfig,
) (map[string]any, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var fc fileConfig
	if err := json.Unmarshal(raw, &fc); err != nil {
		return nil, err
	}

	if fc.Server.PublicIP != "" {
		srv.PublicIP = fc.Server.PublicIP
	}
	if fc.Server.BindHost != "" {
		srv.BindHost = fc.Server.BindHost
	}
	if fc.Server.WebPort > 0 {
		srv.WebPort = fc.Server.WebPort
	}
	if fc.Server.AdminUsername != "" {
		srv.AdminUsername = fc.Server.AdminUsername
	}
	if fc.Server.AdminPassword != "" {
		srv.AdminPassword = fc.Server.AdminPassword
	}
	if fc.Server.APIKey != "" {
		srv.APIKey = fc.Server.APIKey
	}
	if fc.Server.APIBind != "" {
		srv.APIBind = fc.Server.APIBind
	}
	if len(fc.Server.TrustedProxyCIDRs) > 0 {
		srv.TrustedProxyCIDRs = fc.Server.TrustedProxyCIDRs
	}

	if fc.DNS.Enabled != nil {
		dnsCfg.Enabled = *fc.DNS.Enabled
	}
	if fc.DNS.Port > 0 {
		dnsCfg.Port = fc.DNS.Port
	}
	if fc.DNS.DOTPort > 0 {
		dnsCfg.DOTPort = fc.DNS.DOTPort
	}
	if fc.DNS.DOHPort > 0 {
		dnsCfg.DOHPort = fc.DNS.DOHPort
	}
	if len(fc.DNS.Upstreams) > 0 {
		dnsCfg.Upstreams = fc.DNS.Upstreams
	}
	if fc.DNS.RaceMode != "" {
		dnsCfg.RaceMode = fc.DNS.RaceMode
	}
	if fc.DNS.HedgeDelayMs > 0 {
		dnsCfg.HedgeDelayMs = fc.DNS.HedgeDelayMs
	}
	if fc.DNS.CacheSize > 0 {
		dnsCfg.CacheSize = fc.DNS.CacheSize
	}
	if fc.DNS.CacheMinTTL > 0 {
		dnsCfg.CacheMinTTL = fc.DNS.CacheMinTTL
	}
	if fc.DNS.CacheMaxTTL > 0 {
		dnsCfg.CacheMaxTTL = fc.DNS.CacheMaxTTL
	}
	if fc.DNS.ServeStaleSeconds >= 0 {
		dnsCfg.ServeStaleSeconds = fc.DNS.ServeStaleSeconds
	}
	if fc.DNS.QueryTimeoutMs > 0 {
		dnsCfg.QueryTimeoutMs = fc.DNS.QueryTimeoutMs
	}
	if fc.DNS.ECSClientIP != "" {
		dnsCfg.ECSClientIP = fc.DNS.ECSClientIP
	}

	if fc.SNIProxy != nil {
		if fc.SNIProxy.Enabled != nil {
			sniCfg.Enabled = *fc.SNIProxy.Enabled
		}
		if fc.SNIProxy.HTTPPort > 0 {
			sniCfg.HTTPPort = fc.SNIProxy.HTTPPort
		}
		if fc.SNIProxy.HTTPSPort > 0 {
			sniCfg.HTTPSPort = fc.SNIProxy.HTTPSPort
		}
		if fc.SNIProxy.GameChatTLSPort > 0 {
			sniCfg.GameChatTLSPort = fc.SNIProxy.GameChatTLSPort
		}
		if fc.SNIProxy.GameChatXMPPPort > 0 {
			sniCfg.GameChatXMPPPort = fc.SNIProxy.GameChatXMPPPort
		}
		if fc.SNIProxy.RiotRTMPort > 0 {
			sniCfg.RiotRTMPort = fc.SNIProxy.RiotRTMPort
		}
		if fc.SNIProxy.RiotPatcherPort > 0 {
			sniCfg.RiotPatcherPort = fc.SNIProxy.RiotPatcherPort
		}
		if len(fc.SNIProxy.ExtraTLSPorts) > 0 {
			sniCfg.ExtraTLSPorts = fc.SNIProxy.ExtraTLSPorts
		}
		if len(fc.SNIProxy.ExtraPlainPorts) > 0 {
			sniCfg.ExtraPlainPorts = fc.SNIProxy.ExtraPlainPorts
		}
		if fc.SNIProxy.TimeoutSeconds > 0 {
			sniCfg.TimeoutSeconds = fc.SNIProxy.TimeoutSeconds
		}
		if fc.SNIProxy.EnableFragmentation != nil {
			sniCfg.EnableFragmentation = *fc.SNIProxy.EnableFragmentation
		}
		if fc.SNIProxy.FragmentSize > 0 {
			sniCfg.FragmentSize = fc.SNIProxy.FragmentSize
		}
		if fc.SNIProxy.FragmentDelayMs >= 0 {
			sniCfg.FragmentDelayMs = fc.SNIProxy.FragmentDelayMs
		}
		if fc.SNIProxy.OutboundSOCKS5 != "" {
			sniCfg.OutboundSOCKS5 = fc.SNIProxy.OutboundSOCKS5
		}
	}

	if fc.Access.AllowAll != nil {
		accessCfg.AllowAll = *fc.Access.AllowAll
	}
	if len(fc.Access.AllowedIPs) > 0 {
		accessCfg.AllowedIPs = fc.Access.AllowedIPs
	}
	if len(fc.Access.BlockedIPs) > 0 {
		accessCfg.BlockedIPs = fc.Access.BlockedIPs
	}
	if len(fc.Access.DoHTokens) > 0 {
		accessCfg.DoHTokens = fc.Access.DoHTokens
	}
	if fc.Access.RateLimitQPS != nil {
		accessCfg.RateLimitQPS = *fc.Access.RateLimitQPS
	}

	if fc.TLS.AutoCert != nil {
		tlsCfg.AutoCert = *fc.TLS.AutoCert
	}
	if fc.TLS.Domain != "" {
		tlsCfg.Domain = fc.TLS.Domain
		tlsCfg.PanelHTTPS = true
	}
	if fc.TLS.DoTDomain != "" {
		tlsCfg.DoTDomain = fc.TLS.DoTDomain
	}
	if fc.TLS.Email != "" {
		tlsCfg.Email = fc.TLS.Email
	}
	if fc.TLS.CertFile != "" {
		tlsCfg.CertPath = fc.TLS.CertFile
	}
	if fc.TLS.KeyFile != "" {
		tlsCfg.KeyPath = fc.TLS.KeyFile
	}
	if fc.TLS.RedirectPort > 0 {
		tlsCfg.RedirectPort = fc.TLS.RedirectPort
	}

	return fc.Rules, nil
}
