package web

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
	"github.com/ImNixar/PowerGamesDNS/internal/profile"
	"github.com/ImNixar/PowerGamesDNS/internal/qr"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

var portalPageTpl = template.Must(template.New("portal").Parse(portalHTML))
var portalErrTpl = template.Must(template.New("portalErr").Parse(portalErrHTML))

func (ws *WebServer) handlePortalRouter(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/api/sub/"):
		ws.handleSubAPI(w, r)
	case strings.HasPrefix(p, "/sub/"):
		ws.handleSubRoutes(w, r)
	case strings.HasPrefix(p, "/ip/"):
		ws.handleIPRoutes(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (ws *WebServer) portalEndpoints(r *http.Request, clientName string) profile.EndpointConfig {
	pubIP := strings.TrimSpace(ws.settings.GetPublicIP())
	if pubIP == "" || pubIP == "127.0.0.1" || pubIP == "0.0.0.0" {
		if h := SafeRedirectHost(r.Host); h != "" {
			pubIP = h
		}
	}
	tlsSnap := ws.tlsSettings.Snapshot()
	host := strings.TrimSpace(tlsSnap.DoTDomain)
	if host == "" {
		host = strings.TrimSpace(tlsSnap.Domain)
	}
	hasTLS := host != ""
	if host == "" {
		host = pubIP
	}

	dohPort := ws.dnsCfg.DOHPort
	if dohPort <= 0 {
		dohPort = 8443
	}
	dohURL := ""
	if host != "" {
		if dohPort == 443 {
			dohURL = fmt.Sprintf("https://%s/dns-query", host)
		} else {
			dohURL = fmt.Sprintf("https://%s:%d/dns-query", host, dohPort)
		}
	}

	return profile.EndpointConfig{
		ClientName: clientName,
		ServerIP:   pubIP,
		DoHURL:     dohURL,
		DoTHost:    host,
		HasTLS:     hasTLS,
	}
}

func (ws *WebServer) handleSubRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/sub/")
	rest = strings.TrimSuffix(rest, "/")
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	token := parts[0]
	if token == "" {
		http.NotFound(w, r)
		return
	}

	c, err := ws.clients.LookupByToken(token)
	if err != nil || c == nil {
		ws.renderPortalError(w, http.StatusNotFound, "Subscription Not Found", "This subscription link is invalid or has been revoked.")
		return
	}

	if len(parts) == 1 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		ws.renderPortalPage(w, r, *c)
		return
	}

	if len(parts) == 2 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		ep := ws.portalEndpoints(r, c.Name)
		switch parts[1] {
		case "profile.mobileconfig":
			data := profile.BuildAppleMobileConfig(ep)
			w.Header().Set("Content-Type", "application/x-apple-aspen-config")
			w.Header().Set("Content-Disposition", `attachment; filename="PowerGamesDNS.mobileconfig"`)
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return
		case "setup-windows.ps1":
			data := profile.BuildWindowsPowerShell(ep)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="PowerGamesDNS-Setup.ps1"`)
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return
		case "setup-windows.bat":
			data := profile.BuildWindowsBatch(ep)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="PowerGamesDNS-Setup.bat"`)
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(data)
			}
			return
		}
	}

	if len(parts) == 3 && parts[1] == "qr" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		ep := ws.portalEndpoints(r, c.Name)
		var target string
		switch parts[2] {
		case "doh.svg":
			target = ep.DoHURL
		case "dot.svg":
			target = ep.DoTHost
		case "portal.svg":
			scheme := "https"
			if r.TLS == nil {
				scheme = "http"
			}
			target = fmt.Sprintf("%s://%s/sub/%s", scheme, SafeRedirectHost(r.Host), token)
		default:
			http.NotFound(w, r)
			return
		}
		if target == "" {
			target = ep.ServerIP
		}
		svg, qErr := qr.GenerateSVG(target, 180)
		if qErr != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, qErr.Error())
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(svg))
		}
		return
	}

	http.NotFound(w, r)
}

func (ws *WebServer) handleSubAPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/sub/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	token := parts[0]

	c, err := ws.clients.LookupByToken(token)
	if err != nil || c == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "subscription not found")
		return
	}

	if len(parts) == 2 && parts[1] == "test" {
		if r.Method != http.MethodGet {
			httpx.WriteMethodNotAllowed(w, "GET")
			return
		}
		ws.handlePortalLiveTest(w, r, *c)
		return
	}

	if len(parts) == 1 || (len(parts) == 2 && parts[1] == "sync") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteMethodNotAllowed(w, "GET, HEAD")
			return
		}
		view := ws.clients.ViewClient(*c, time.Now())
		// Explicitly scrub secret & internal operator notes from read-only portal API.
		view.RegisterSecret = ""
		view.Note = ""
		ep := ws.portalEndpoints(r, c.Name)
		detectedIP := netutil.ClientIP(r)
		allowed, _ := ws.clients.IsIPAllowed(detectedIP)

		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"client":             view.Client,
			"detected_ip":        detectedIP,
			"ip_authorized":      allowed,
			"server_dns":         ep.ServerIP,
			"doh_url":            ep.DoHURL,
			"dot_host":           ep.DoTHost,
			"dot_port":           ws.dnsCfg.DOTPort,
			"has_domain":         ep.HasTLS,
			"traffic_used_bytes": view.TrafficUsedBytes,
			"traffic_limit_gb":   view.TrafficLimitGB,
			"expires_at":         view.ExpiresAt,
			"next_traffic_reset": view.NextTrafficReset,
			"quota_exceeded":     view.QuotaExceeded,
			"sync_mode":          effectiveSyncMode(c.SyncMode),
		})
		return
	}

	http.NotFound(w, r)
}

func (ws *WebServer) handlePortalLiveTest(w http.ResponseWriter, r *http.Request, c database.Client) {
	detectedIP := netutil.ClientIP(r)
	allowed, matched := ws.clients.IsIPAllowed(detectedIP)
	isBoundToMe := allowed && matched != nil && matched.ID == c.ID

	type probeTarget struct {
		Name string `json:"name"`
		Addr string `json:"addr"`
	}
	targets := []probeTarget{
		{Name: "Riot / Valorant Auth", Addr: "auth.riotgames.com:443"},
		{Name: "Steam Store", Addr: "store.steampowered.com:443"},
		{Name: "Epic Games", Addr: "api.epicgames.dev:443"},
		{Name: "Discord Gateway", Addr: "discord.com:443"},
		{Name: "PlayStation Network", Addr: "ca.account.sony.com:443"},
		{Name: "Xbox Live", Addr: "xboxlive.com:443"},
	}

	type probeResult struct {
		Name      string  `json:"name"`
		LatencyMs float64 `json:"latency_ms"`
		Reachable bool    `json:"reachable"`
	}
	results := make([]probeResult, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t probeTarget) {
			defer wg.Done()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", t.Addr, 2200*time.Millisecond)
			if err != nil {
				results[idx] = probeResult{Name: t.Name, Reachable: false}
				return
			}
			_ = conn.Close()
			ms := float64(time.Since(start).Microseconds()) / 1000.0
			results[idx] = probeResult{
				Name:      t.Name,
				LatencyMs: float64(int(ms*10)) / 10.0,
				Reachable: true,
			}
		}(i, tgt)
	}
	wg.Wait()

	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"detected_ip":     detectedIP,
		"ip_authorized":   allowed,
		"bound_to_client": isBoundToMe,
		"probes":          results,
	})
}

func (ws *WebServer) handleIPRoutes(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/ip/")
	token = strings.TrimSuffix(token, "/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		ws.renderPortalError(w, http.StatusOK, "IP Sync Endpoint",
			fmt.Sprintf("Send POST /ip/%s with your registration secret or open your subscriber portal /sub/%s.", token, token))
		return
	case http.MethodPost:
		var req struct {
			Secret string `json:"secret"`
			IP     string `json:"ip"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		targetIP := strings.TrimSpace(req.IP)
		if targetIP == "" {
			targetIP = netutil.ClientIP(r)
		}

		updated, err := ws.clients.RegisterIP(token, strings.TrimSpace(req.Secret), targetIP)
		if err != nil {
			status := httpx.ClientErrorStatus(err)
			reason := "error"
			switch err {
			case service.ErrRegisterSecret:
				reason = "secret"
			case database.ErrClientSuspended:
				reason = "suspended"
			case database.ErrClientExpired:
				reason = "expired"
			case database.ErrQuotaExceeded:
				reason = "quota"
			case database.ErrDuplicateIPConflict:
				reason = "conflict"
			case service.ErrInvalidIP:
				reason = "invalid"
			}
			httpx.WriteJSON(w, status, map[string]any{
				"error":  err.Error(),
				"reason": reason,
			})
			return
		}
		view := ws.clients.ViewClient(updated, time.Now())
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"status":             "bound",
			"bound_ip":           targetIP,
			"allowed_ips":        view.AllowedIPs,
			"traffic_used_bytes": view.TrafficUsedBytes,
			"traffic_limit_gb":   view.TrafficLimitGB,
			"expires_at":         view.ExpiresAt,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) renderPortalPage(w http.ResponseWriter, r *http.Request, c database.Client) {
	sub := ws.subSettings.Snapshot()
	view := ws.clients.ViewClient(c, time.Now())
	ep := ws.portalEndpoints(r, c.Name)
	detectedIP := netutil.ClientIP(r)
	allowed, _ := ws.clients.IsIPAllowed(detectedIP)

	statusLabel := "Active"
	statusClass := "ok"
	now := time.Now()
	switch {
	case !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt):
		statusLabel = "Expired"
		statusClass = "bad"
	case !c.Enabled:
		statusLabel = "Suspended"
		statusClass = "bad"
	case view.QuotaExceeded:
		statusLabel = "Quota Exceeded"
		statusClass = "warn"
	}

	usedGB := float64(view.TrafficUsedBytes) / float64(1<<30)
	pct := 0
	if view.TrafficLimitGB > 0 {
		pct = int((usedGB / view.TrafficLimitGB) * 100)
		if pct > 100 {
			pct = 100
		}
	}

	expiresStr := "Lifetime"
	if !c.ExpiresAt.IsZero() {
		expiresStr = c.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC")
	}

	data := struct {
		Title        string
		ThemeCSS     template.CSS
		ClientName   string
		Token        string
		StatusLabel  string
		StatusClass  string
		DetectedIP   string
		IPAuthorized bool
		BoundIPs     string
		ServerIP     string
		DoHURL       string
		DoTHost      string
		DoTPort      int
		HasTLS       bool
		SyncMode     string
		UsedGB       string
		LimitGB      string
		HasLimit     bool
		QuotaPct     int
		ExpiresAt    string
		LinuxCmd     string
		MikroTikCmd  string
	}{
		Title:        sub.Title,
		ThemeCSS:     template.CSS(SanitizeThemeCSS(sub.ThemeCSS)),
		ClientName:   c.Name,
		Token:        c.Token,
		StatusLabel:  statusLabel,
		StatusClass:  statusClass,
		DetectedIP:   detectedIP,
		IPAuthorized: allowed,
		BoundIPs:     strings.Join(c.AllowedIPs, ", "),
		ServerIP:     ep.ServerIP,
		DoHURL:       ep.DoHURL,
		DoTHost:      ep.DoTHost,
		DoTPort:      ws.dnsCfg.DOTPort,
		HasTLS:       ep.HasTLS,
		SyncMode:     effectiveSyncMode(c.SyncMode),
		UsedGB:       fmt.Sprintf("%.2f", usedGB),
		LimitGB:      fmt.Sprintf("%.1f", view.TrafficLimitGB),
		HasLimit:     view.TrafficLimitGB > 0,
		QuotaPct:     pct,
		ExpiresAt:    expiresStr,
		LinuxCmd:     profile.BuildLinuxCommand(ep),
		MikroTikCmd:  profile.BuildMikroTikScript(ep),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_ = portalPageTpl.Execute(w, data)
	}
}

func (ws *WebServer) renderPortalError(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = portalErrTpl.Execute(w, map[string]string{
		"Title":   title,
		"Message": msg,
	})
}

func effectiveSyncMode(m string) string {
	if m == "one_tap" {
		return "one_tap"
	}
	return "secret"
}

const portalErrHTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} — PowerGamesDNS</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b14;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;padding:24px}
.box{max-width:480px;background:#0f172a;border:1px solid #1e293b;border-radius:16px;padding:28px;text-align:center}
h1{margin:0 0 10px;font-size:1.3rem;color:#38bdf8}p{margin:0;color:#94a3b8;line-height:1.5;word-break:break-word}</style>
</head><body><div class="box"><h1>{{.Title}}</h1><p>{{.Message}}</p></div></body></html>`

const portalHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}} — {{.ClientName}}</title>
<style>
:root{--bg:#060a14;--card:#0f172a;--border:#1e293b;--fg:#e2e8f0;--muted:#94a3b8;--accent:#00f0ff;--ok:#10b981;--bad:#ef4444;--warn:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at top,#0f1d36 0%,var(--bg) 55%);color:var(--fg);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;min-height:100vh;padding:20px}
.container{max-width:920px;margin:0 auto;display:grid;gap:16px}
.card{background:rgba(15,23,42,.92);border:1px solid var(--border);border-radius:16px;padding:20px;box-shadow:0 10px 30px rgba(0,0,0,.35)}
.row{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
.badge{padding:4px 12px;border-radius:999px;font-size:.8rem;font-weight:700;text-transform:uppercase}
.badge.ok{background:rgba(16,185,129,.15);color:var(--ok);border:1px solid rgba(16,185,129,.35)}
.badge.bad{background:rgba(239,68,68,.15);color:var(--bad);border:1px solid rgba(239,68,68,.35)}
.badge.warn{background:rgba(245,158,11,.15);color:var(--warn);border:1px solid rgba(245,158,11,.35)}
h1,h2,h3{margin:0 0 8px}
.muted{color:var(--muted);font-size:.9rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.kv{background:#0b1220;border:1px solid #1e293b;border-radius:12px;padding:12px}
.kv .k{font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.kv .v{font-family:ui-monospace,monospace;font-size:.95rem;margin-top:4px;word-break:break-all}
.btn{display:inline-flex;align-items:center;gap:8px;border:none;border-radius:10px;padding:10px 16px;font-weight:600;cursor:pointer;text-decoration:none;font-size:.9rem;transition:.15s}
.btn-primary{background:linear-gradient(135deg,#00d2ff,#3a7bd5);color:#04101f}
.btn-secondary{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
.btn:hover{filter:brightness(1.08)}
input{background:#0b1220;border:1px solid #334155;color:#fff;padding:10px 12px;border-radius:10px;font-size:.9rem;min-width:210px}
.bar{height:10px;background:#1e293b;border-radius:999px;overflow:hidden;margin-top:8px}
.bar>div{height:100%;background:linear-gradient(90deg,#00f0ff,#10b981)}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}
.tab{padding:8px 14px;border-radius:10px;background:#0b1220;border:1px solid #1e293b;color:var(--muted);cursor:pointer;font-weight:600}
.tab.active{background:#16243d;color:var(--accent);border-color:rgba(0,240,255,.4)}
.panel{display:none}.panel.active{display:block}
pre{background:#060a14;border:1px solid #1e293b;border-radius:10px;padding:12px;overflow:auto;font-size:.82rem;color:#7df9ff}
.qr-grid{display:flex;flex-wrap:wrap;gap:18px;margin-top:10px}
.qr-box{text-align:center;background:#0b1220;border:1px solid #1e293b;border-radius:12px;padding:12px}
.qr-box img{width:140px;height:140px;border-radius:8px;display:block;margin:0 auto 8px}
{{.ThemeCSS}}
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <div class="row">
      <div>
        <h1>⚡ {{.Title}}</h1>
        <div class="muted">Account: <strong>{{.ClientName}}</strong> • Expires: {{.ExpiresAt}}</div>
      </div>
      <span class="badge {{.StatusClass}}">{{.StatusLabel}}</span>
    </div>
    {{if .HasLimit}}
    <div style="margin-top:14px">
      <div class="row muted"><span>Traffic Quota</span><span>{{.UsedGB}} / {{.LimitGB}} GB ({{.QuotaPct}}%)</span></div>
      <div class="bar"><div style="width:{{.QuotaPct}}%"></div></div>
    </div>
    {{end}}
  </div>

  <div class="card">
    <h2>📡 Your IP &amp; 1-Click Sync</h2>
    <div class="grid" style="margin:12px 0">
      <div class="kv"><div class="k">Detected Connection IP</div><div class="v">{{.DetectedIP}} {{if .IPAuthorized}}<span style="color:#10b981">(Authorized)</span>{{else}}<span style="color:#f59e0b">(Not Bound)</span>{{end}}</div></div>
      <div class="kv"><div class="k">Bound IP(s) / CIDR</div><div class="v" id="bound-ips">{{if .BoundIPs}}{{.BoundIPs}}{{else}}None{{end}}</div></div>
    </div>
    <div class="row" style="justify-content:flex-start">
      {{if ne .SyncMode "one_tap"}}
      <input type="password" id="reg-secret" placeholder="Enter Registration Secret" autocomplete="off">
      {{end}}
      <button class="btn btn-primary" id="sync-btn">Sync My Current IP ({{.DetectedIP}})</button>
      <span id="sync-msg" class="muted"></span>
    </div>
  </div>

  <div class="card">
    <h2>🚀 1-Click Profiles &amp; DNS Endpoints</h2>
    <div class="grid" style="margin:12px 0">
      <div class="kv"><div class="k">Primary DNS (IPv4)</div><div class="v">{{.ServerIP}}</div></div>
      <div class="kv"><div class="k">Secondary DNS</div><div class="v">1.1.1.1</div></div>
      {{if .HasTLS}}
      <div class="kv"><div class="k">DNS-over-HTTPS (DoH)</div><div class="v">{{.DoHURL}}</div></div>
      <div class="kv"><div class="k">DNS-over-TLS (DoT)</div><div class="v">{{.DoTHost}}</div></div>
      {{end}}
    </div>
    <div class="row" style="justify-content:flex-start;margin-top:12px">
      <a class="btn btn-primary" href="/sub/{{.Token}}/profile.mobileconfig">📱 Apple iOS / macOS (.mobileconfig)</a>
      <a class="btn btn-secondary" href="/sub/{{.Token}}/setup-windows.ps1">🪟 Windows 1-Click (.ps1)</a>
      <a class="btn btn-secondary" href="/sub/{{.Token}}/setup-windows.bat">🪟 Windows Batch (.bat)</a>
      <button class="btn btn-secondary" id="test-btn">🧪 Test My DNS &amp; Game Ping</button>
    </div>
    <div id="test-out" style="margin-top:12px"></div>
    <div class="qr-grid">
      <div class="qr-box"><img src="/sub/{{.Token}}/qr/portal.svg" alt="Portal QR"><div class="muted">Portal Link</div></div>
      {{if .HasTLS}}
      <div class="qr-box"><img src="/sub/{{.Token}}/qr/doh.svg" alt="DoH QR"><div class="muted">DoH Endpoint</div></div>
      <div class="qr-box"><img src="/sub/{{.Token}}/qr/dot.svg" alt="DoT QR"><div class="muted">DoT Host</div></div>
      {{end}}
    </div>
  </div>

  <div class="card">
    <h2>🎮 Device Setup Guides</h2>
    <div class="tabs" role="tablist">
      <button class="tab active" data-tab="win">Windows</button>
      <button class="tab" data-tab="console">PS5 / Xbox / Switch</button>
      <button class="tab" data-tab="mobile">Android / iOS</button>
      <button class="tab" data-tab="linux">Linux / RouterOS</button>
    </div>
    <div class="panel active" id="tab-win">
      <p class="muted">Download and right-click <strong>Run with PowerShell</strong> on <code>PowerGamesDNS-Setup.ps1</code> (run with <code>-Reset</code> to revert to DHCP), or set Primary DNS to <code>{{.ServerIP}}</code> and Secondary DNS to <code>1.1.1.1</code>.</p>
    </div>
    <div class="panel" id="tab-console">
      <p class="muted">On PlayStation 4/5, Xbox Series X/S, or Nintendo Switch: open Network Settings &rarr; Custom/Manual DNS &rarr; Primary DNS: <code>{{.ServerIP}}</code>, Secondary DNS: <code>1.1.1.1</code>. Then click <strong>Sync My Current IP</strong> above from a device on the same Wi-Fi.</p>
    </div>
    <div class="panel" id="tab-mobile">
      <p class="muted"><strong>iOS / macOS:</strong> Tap the <em>Apple (.mobileconfig)</em> button above, open Settings &rarr; Profile Downloaded &rarr; Install.<br><strong>Android 9+:</strong> Settings &rarr; Network &amp; Internet &rarr; Private DNS &rarr; Private DNS provider hostname: <code>{{if .HasTLS}}{{.DoTHost}}{{else}}Requires custom domain TLS{{end}}</code>.</p>
    </div>
    <div class="panel" id="tab-linux">
      <p class="muted"><strong>Linux (systemd-resolved):</strong></p>
      <pre>{{.LinuxCmd}}</pre>
      <p class="muted"><strong>MikroTik RouterOS:</strong></p>
      <pre>{{.MikroTikCmd}}</pre>
    </div>
  </div>
</div>

<script>
document.querySelectorAll('.tab').forEach(function(btn){
  btn.addEventListener('click',function(){
    document.querySelectorAll('.tab').forEach(function(b){b.classList.remove('active')});
    document.querySelectorAll('.panel').forEach(function(p){p.classList.remove('active')});
    btn.classList.add('active');
    document.getElementById('tab-'+btn.dataset.tab).classList.add('active');
  });
});

document.getElementById('sync-btn').addEventListener('click',async function(){
  var msg=document.getElementById('sync-msg');
  msg.textContent='Syncing...';
  var secEl=document.getElementById('reg-secret');
  var body={secret: secEl ? secEl.value : ''};
  try{
    var res=await fetch('/ip/{{.Token}}',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    var data=await res.json();
    if(!res.ok){ msg.textContent='Error: '+(data.error||res.status); msg.style.color='#ef4444'; return; }
    document.getElementById('bound-ips').textContent=(data.allowed_ips||[]).join(', ');
    msg.textContent='Synced '+data.bound_ip+'!';
    msg.style.color='#10b981';
  }catch(e){ msg.textContent='Network error'; msg.style.color='#ef4444'; }
});

document.getElementById('test-btn').addEventListener('click',async function(){
  var out=document.getElementById('test-out');
  out.innerHTML='<span class="muted">Probing game gateways...</span>';
  try{
    var res=await fetch('/api/sub/{{.Token}}/test');
    var data=await res.json();
    var html='<div class="grid">';
    (data.probes||[]).forEach(function(p){
      html+='<div class="kv"><div class="k">'+p.name+'</div><div class="v" style="color:'+(p.reachable?'#10b981':'#ef4444')+'">'+(p.reachable?(p.latency_ms+' ms'):'Unreachable')+'</div></div>';
    });
    html+='</div>';
    out.innerHTML=html;
  }catch(e){ out.textContent='Test failed'; }
});
</script>
</body>
</html>`
