package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

func (ws *WebServer) dohURL() string {
	tlsSnap := ws.tlsSettings.Snapshot()
	host := strings.TrimSpace(tlsSnap.DoTDomain)
	if host == "" {
		host = strings.TrimSpace(tlsSnap.Domain)
	}
	if host == "" {
		host = strings.TrimSpace(ws.settings.GetPublicIP())
	}
	if host == "" {
		return ""
	}
	port := ws.dnsCfg.DOHPort
	if port <= 0 {
		port = 8443
	}
	if port == 443 {
		return fmt.Sprintf("https://%s/dns-query", host)
	}
	return fmt.Sprintf("https://%s:%d/dns-query", host, port)
}

func (ws *WebServer) handleSubscriptionSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		httpx.WriteJSON(w, http.StatusOK, ws.subSettings.Snapshot())
	case http.MethodPost:
		var req struct {
			Enabled             *bool   `json:"enabled"`
			ListenIP            *string `json:"listen_ip"`
			Domain              *string `json:"domain"`
			Port                *int    `json:"port"`
			Title               *string `json:"title"`
			ThemeCSS            *string `json:"theme_css"`
			UsePanelCertificate *bool   `json:"use_panel_certificate"`
			DefaultSyncMode     *string `json:"default_sync_mode"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		if req.Port != nil && *req.Port != 0 {
			if _, err := netutil.ValidatePort(*req.Port, nil); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
		}

		err := ws.subSettings.Apply(ws.db, func(s *database.SubscriptionSettings) {
			if req.Enabled != nil {
				s.Enabled = *req.Enabled
			}
			if req.ListenIP != nil {
				s.ListenIP = strings.TrimSpace(*req.ListenIP)
			}
			if req.Domain != nil {
				s.Domain = strings.ToLower(strings.TrimSpace(*req.Domain))
			}
			if req.Port != nil {
				s.Port = *req.Port
				s.PortExplicit = *req.Port > 0
			}
			if req.Title != nil {
				t := strings.TrimSpace(*req.Title)
				if t != "" {
					s.Title = t
				}
			}
			if req.ThemeCSS != nil {
				s.ThemeCSS = SanitizeThemeCSS(*req.ThemeCSS)
			}
			if req.UsePanelCertificate != nil {
				s.UsePanelCertificate = *req.UsePanelCertificate
			}
			if req.DefaultSyncMode != nil {
				if *req.DefaultSyncMode == "one_tap" {
					s.DefaultSyncMode = "one_tap"
				} else {
					s.DefaultSyncMode = "secret"
				}
			}
		})
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}

		if err := ws.rebindSubscriberListener(); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, fmt.Sprintf("saved settings, but listener rebind failed: %v", err))
			return
		}
		httpx.WriteJSON(w, http.StatusOK, ws.subSettings.Snapshot())
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (ws *WebServer) validateDistinctSubscriberCert(snap database.SubscriptionSnapshot) error {
	if snap.UsePanelCertificate || snap.Domain == "" {
		return nil
	}
	return service.ValidateDomainCertificate(snap.CertPath, snap.KeyPath, snap.Domain)
}
