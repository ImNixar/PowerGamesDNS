package profile

import (
	"strings"
	"testing"
)

func TestProfileGenerators(t *testing.T) {
	cfg := EndpointConfig{
		ClientName: "Ali-iPhone",
		ServerIP:   "203.0.113.10",
		DoHURL:     "https://dns.example.com:8443/dns-query",
		DoTHost:    "dns.example.com",
		HasTLS:     true,
	}
	mc := string(BuildAppleMobileConfig(cfg))
	if !strings.Contains(mc, "com.apple.dnsSettings.managed") || !strings.Contains(mc, cfg.DoHURL) {
		t.Fatalf("invalid mobileconfig: %s", mc)
	}
	ps := string(BuildWindowsPowerShell(cfg))
	if !strings.Contains(ps, "Set-DnsClientServerAddress") || !strings.Contains(ps, cfg.ServerIP) {
		t.Fatalf("invalid ps1: %s", ps)
	}
	bat := string(BuildWindowsBatch(cfg))
	if !strings.Contains(bat, "netsh interface ip set dns") {
		t.Fatalf("invalid bat: %s", bat)
	}
}
