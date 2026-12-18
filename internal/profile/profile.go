package profile

import (
	"fmt"
	"html"
	"strings"

	"github.com/google/uuid"
)

// EndpointConfig holds a subscriber's DNS connection parameters for profile generation.
type EndpointConfig struct {
	ClientName string
	ServerIP   string
	DoHURL     string
	DoTHost    string
	HasTLS     bool
}

// BuildAppleMobileConfig returns an Apple .mobileconfig XML profile configuring native DoH or DoT on iOS/macOS.
func BuildAppleMobileConfig(cfg EndpointConfig) []byte {
	topUUID := uuid.NewString()
	dnsUUID := uuid.NewString()

	protocol := "HTTPS"
	serverBlock := fmt.Sprintf(`<key>ServerURL</key>
			<string>%s</string>`, html.EscapeString(cfg.DoHURL))
	if !cfg.HasTLS || cfg.DoHURL == "" {
		// Fall back to DoT if DoH URL is empty (though Apple requires HTTPS or TLS for encrypted DNS).
		protocol = "TLS"
		serverBlock = fmt.Sprintf(`<key>ServerName</key>
			<string>%s</string>`, html.EscapeString(cfg.DoTHost))
	}

	var addrBlock string
	if cfg.ServerIP != "" {
		addrBlock = fmt.Sprintf(`<key>ServerAddresses</key>
			<array>
				<string>%s</string>
			</array>`, html.EscapeString(cfg.ServerIP))
	}

	name := strings.TrimSpace(cfg.ClientName)
	if name == "" {
		name = "PowerGamesDNS"
	}

	xml := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>DNSSettings</key>
			<dict>
				<key>DNSProtocol</key>
				<string>%s</string>
				%s
				%s
			</dict>
			<key>PayloadDescription</key>
			<string>Configures encrypted PowerGamesDNS resolution for gaming and unrestricted access.</string>
			<key>PayloadDisplayName</key>
			<string>PowerGamesDNS (%s)</string>
			<key>PayloadIdentifier</key>
			<string>com.powergamesdns.dns.%s</string>
			<key>PayloadType</key>
			<string>com.apple.dnsSettings.managed</string>
			<key>PayloadUUID</key>
			<string>%s</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>PowerGamesDNS Encrypted DNS Profile</string>
	<key>PayloadDisplayName</key>
	<string>PowerGamesDNS</string>
	<key>PayloadIdentifier</key>
	<string>com.powergamesdns.profile.%s</string>
	<key>PayloadRemovalDisallowed</key>
	<false/>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>%s</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`, protocol, addrBlock, serverBlock, html.EscapeString(name), dnsUUID, dnsUUID, topUUID, topUUID)
	return []byte(xml)
}

// BuildWindowsPowerShell returns a self-elevating PowerShell script to apply or reset PowerGamesDNS on active adapters.
func BuildWindowsPowerShell(cfg EndpointConfig) []byte {
	ip := cfg.ServerIP
	if ip == "" {
		ip = "1.1.1.1"
	}
	script := fmt.Sprintf(`# PowerGamesDNS Windows 1-Click DNS Setup
param([switch]$Reset)

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $quotedPath = '"' + $PSCommandPath + '"'
    $argsList = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$quotedPath)
    if ($Reset) { $argsList += '-Reset' }
    Start-Process powershell -Verb RunAs -ArgumentList $argsList
    exit
}

$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false }
foreach ($a in $adapters) {
    if ($Reset) {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        Write-Host "Reset DNS to DHCP on $($a.Name)" -ForegroundColor Yellow
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @("%s","1.1.1.1")
        Write-Host "Applied PowerGamesDNS (%s) on $($a.Name)" -ForegroundColor Green
    }
}
ipconfig /flushdns | Out-Null
Write-Host "Done! Press any key to close..." -ForegroundColor Cyan
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
`, ip, ip)
	return []byte(script)
}

// BuildWindowsBatch returns a simple double-clickable .bat wrapper using netsh for Windows 10/11.
func BuildWindowsBatch(cfg EndpointConfig) []byte {
	ip := cfg.ServerIP
	if ip == "" {
		ip = "1.1.1.1"
	}
	bat := fmt.Sprintf(`@echo off
title PowerGamesDNS 1-Click Setup
net session >nul 2>&1
if %%errorlevel%% neq 0 (
    powershell -Command "Start-Process '%%~f0' -Verb RunAs"
    exit /b
)
echo Applying PowerGamesDNS (%s) to active interfaces...
for /f "tokens=3*" %%%%A in ('netsh interface show interface ^| findstr /i "Connected"') do (
    netsh interface ip set dns name="%%%%B" static %s primary >nul 2>&1
    netsh interface ip add dns name="%%%%B" 1.1.1.1 index=2 >nul 2>&1
)
ipconfig /flushdns >nul
echo PowerGamesDNS applied!
pause
`, ip, ip)
	return []byte(bat)
}

// BuildLinuxCommand returns a single-line resolvectl/nmcli setup snippet.
func BuildLinuxCommand(cfg EndpointConfig) string {
	ip := cfg.ServerIP
	if ip == "" {
		ip = "1.1.1.1"
	}
	if cfg.DoTHost != "" && cfg.HasTLS {
		return fmt.Sprintf(`IFACE=$(ip route show default | awk '{print $5; exit}') && sudo resolvectl dns "$IFACE" "%s#%s" && sudo resolvectl dnsovertls "$IFACE" yes`, ip, cfg.DoTHost)
	}
	return fmt.Sprintf(`IFACE=$(ip route show default | awk '{print $5; exit}') && sudo resolvectl dns "$IFACE" "%s"`, ip)
}

// BuildMikroTikScript returns a RouterOS v7 command snippet.
func BuildMikroTikScript(cfg EndpointConfig) string {
	if cfg.DoHURL != "" && cfg.HasTLS {
		return fmt.Sprintf(`/ip dns set servers=%s use-doh-server="%s" verify-doh-cert=yes allow-remote-requests=yes`, cfg.ServerIP, cfg.DoHURL)
	}
	return fmt.Sprintf(`/ip dns set servers=%s,1.1.1.1 allow-remote-requests=yes`, cfg.ServerIP)
}
