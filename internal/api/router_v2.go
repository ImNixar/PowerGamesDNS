package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/httpx"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

type v2ClientDTO struct {
	ID              string            `json:"id"`
	UUID            string            `json:"uuid"`
	DisplayName     string            `json:"display_name"`
	Token           string            `json:"token"`
	AllowedIPs      []string          `json:"allowed_ips"`
	ExpiresAt       time.Time         `json:"expires_at"`
	QuotaLimitGB    float64           `json:"quota_limit_gb"`
	QuotaUsedBytes  uint64            `json:"quota_used_bytes"`
	QuotaExceeded   bool              `json:"quota_exceeded"`
	QuotaResetCycle string            `json:"quota_reset_cycle,omitempty"`
	NextQuotaReset  *time.Time        `json:"next_quota_reset,omitempty"`
	PolicyMode      string            `json:"policy_mode,omitempty"`
	PolicyOverrides map[string]bool   `json:"policy_overrides,omitempty"`
	PolicyIDs       []string          `json:"policy_ids,omitempty"`
	CustomProxied   []string          `json:"custom_proxied,omitempty"`
	CustomDirect    []string          `json:"custom_direct,omitempty"`
	CustomBlocked   []string          `json:"custom_blocked,omitempty"`
	CustomRecords   map[string]string `json:"custom_records,omitempty"`
	Note            string            `json:"note,omitempty"`
	Enabled         bool              `json:"enabled"`
	RegisterSecret  string            `json:"register_secret,omitempty"`
	SyncMode        string            `json:"sync_mode,omitempty"`
}

func (a *Router) toV2DTO(c database.Client, now time.Time) v2ClientDTO {
	view := a.clients.ViewClient(c, now)
	return v2ClientDTO{
		ID:              view.ID,
		UUID:            view.UUID,
		DisplayName:     view.Name,
		Token:           view.Token,
		AllowedIPs:      view.AllowedIPs,
		ExpiresAt:       view.ExpiresAt,
		QuotaLimitGB:    view.TrafficLimitGB,
		QuotaUsedBytes:  view.TrafficUsedBytes,
		QuotaExceeded:   view.QuotaExceeded,
		QuotaResetCycle: view.TrafficResetCycle,
		NextQuotaReset:  view.NextTrafficReset,
		PolicyMode:      view.PolicyMode,
		PolicyOverrides: view.PolicyOverrides,
		PolicyIDs:       view.CustomPolicies,
		CustomProxied:   view.CustomProxied,
		CustomDirect:    view.CustomDirect,
		CustomBlocked:   view.CustomBlocked,
		CustomRecords:   view.CustomRecords,
		Note:            view.Note,
		Enabled:         view.Enabled,
		RegisterSecret:  view.RegisterSecret,
		SyncMode:        view.SyncMode,
	}
}

// RegisterV2 attaches strict REST API v2 routes onto mux.
func (a *Router) RegisterV2(mux *http.ServeMux) {
	mux.HandleFunc("/api/v2/version", a.BindGate(a.handleVersion))
	mux.HandleFunc("/api/v2/status", a.SecurityMiddleware(a.handleStatus))
	mux.HandleFunc("/api/v2/clients", a.SecurityMiddleware(a.handleV2Clients))
	mux.HandleFunc("/api/v2/clients/", a.SecurityMiddleware(a.handleV2ClientItem))
	mux.HandleFunc("/api/v2/policies", a.SecurityMiddleware(a.handleV2Policies))
	mux.HandleFunc("/api/v2/cache/flush", a.SecurityMiddleware(a.handleFlushCache))
	mux.HandleFunc("/api/v2/backup", a.SecurityMiddleware(a.handleV2BackupExport))
	mux.HandleFunc("/api/v2/backup/restore", a.SecurityMiddleware(a.handleV2BackupRestore))
	mux.HandleFunc("/api/v2/update/check", a.SecurityMiddleware(a.handleV2UpdateCheck))
}

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "about:blank",
		"title":  title,
		"status": status,
		"detail": detail,
	})
}

func decodeStrict(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func (a *Router) handleV2Clients(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		list, err := a.db.ListClients()
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "Database Error", err.Error())
			return
		}
		limit := 50
		if rawL := r.URL.Query().Get("limit"); rawL != "" {
			if n, pErr := strconv.Atoi(rawL); pErr == nil && n > 0 {
				if n > 200 {
					n = 200
				}
				limit = n
			}
		}
		cursor := 0
		if rawC := r.URL.Query().Get("cursor"); rawC != "" {
			if cVal, pErr := strconv.Atoi(rawC); pErr == nil && cVal >= 0 {
				cursor = cVal
			}
		}
		if cursor > len(list) {
			cursor = len(list)
		}
		end := cursor + limit
		nextCursor := ""
		if end < len(list) {
			nextCursor = strconv.Itoa(end)
		} else {
			end = len(list)
		}

		now := time.Now()
		items := make([]v2ClientDTO, 0, end-cursor)
		for _, c := range list[cursor:end] {
			items = append(items, a.toV2DTO(c, now))
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"items":       items,
			"next_cursor": nextCursor,
		})

	case http.MethodPost:
		var req struct {
			DisplayName     string            `json:"display_name"`
			Days            int               `json:"days"`
			ExpiresAt       *time.Time        `json:"expires_at"`
			AllowedIPs      []string          `json:"allowed_ips"`
			Enabled         *bool             `json:"enabled"`
			QuotaLimitGB    float64           `json:"quota_limit_gb"`
			QuotaResetCycle string            `json:"quota_reset_cycle"`
			PolicyMode      string            `json:"policy_mode"`
			PolicyOverrides map[string]bool   `json:"policy_overrides"`
			PolicyIDs       []string          `json:"policy_ids"`
			CustomProxied   []string          `json:"custom_proxied"`
			CustomDirect    []string          `json:"custom_direct"`
			CustomBlocked   []string          `json:"custom_blocked"`
			CustomRecords   map[string]string `json:"custom_records"`
			Note            string            `json:"note"`
			SyncMode        string            `json:"sync_mode"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeProblem(w, http.StatusBadRequest, "Invalid Request", err.Error())
			return
		}
		c, err := a.clients.ProvisionClient(service.ProvisionRequest{
			Name:              req.DisplayName,
			Days:              req.Days,
			ExpiresAt:         req.ExpiresAt,
			AllowedIPs:        req.AllowedIPs,
			Enabled:           req.Enabled,
			TrafficLimitGB:    req.QuotaLimitGB,
			TrafficResetCycle: req.QuotaResetCycle,
			PolicyMode:        req.PolicyMode,
			PolicyOverrides:   req.PolicyOverrides,
			CustomPolicies:    req.PolicyIDs,
			CustomProxied:     req.CustomProxied,
			CustomDirect:      req.CustomDirect,
			CustomBlocked:     req.CustomBlocked,
			CustomRecords:     req.CustomRecords,
			Note:              req.Note,
			SyncMode:          req.SyncMode,
		})
		if err != nil {
			writeProblem(w, httpx.ClientErrorStatus(err), "Client Creation Failed", err.Error())
			return
		}
		w.Header().Set("Location", fmt.Sprintf("/api/v2/clients/%s", c.ID))
		httpx.WriteJSON(w, http.StatusCreated, a.toV2DTO(c, time.Now()))

	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *Router) handleV2ClientItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v2/clients/")
	rest = strings.TrimSuffix(rest, "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]

	if len(parts) == 3 && parts[1] == "actions" {
		if r.Method != http.MethodPost {
			httpx.WriteMethodNotAllowed(w, "POST")
			return
		}
		switch parts[2] {
		case "reset-traffic":
			c, err := a.clients.ResetTraffic(id)
			if err != nil {
				writeProblem(w, httpx.ClientErrorStatus(err), "Action Failed", err.Error())
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.toV2DTO(c, time.Now()))
		case "regenerate-uuid":
			c, err := a.clients.RegenerateUUID(id)
			if err != nil {
				writeProblem(w, httpx.ClientErrorStatus(err), "Action Failed", err.Error())
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.toV2DTO(c, time.Now()))
		case "regenerate-secret":
			c, err := a.clients.RegenerateRegisterSecret(id)
			if err != nil {
				writeProblem(w, httpx.ClientErrorStatus(err), "Action Failed", err.Error())
				return
			}
			httpx.WriteJSON(w, http.StatusOK, a.toV2DTO(c, time.Now()))
		default:
			writeProblem(w, http.StatusNotFound, "Unknown Action", "unsupported client action")
		}
		return
	}

	if len(parts) != 1 {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		c, err := a.clients.LookupByID(id)
		if err != nil {
			writeProblem(w, httpx.ClientErrorStatus(err), "Not Found", err.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a.toV2DTO(*c, time.Now()))

	case http.MethodPatch, http.MethodPut:
		var req struct {
			DisplayName     *string            `json:"display_name"`
			UUID            *string            `json:"uuid"`
			AllowedIPs      *[]string          `json:"allowed_ips"`
			Days            *int               `json:"days"`
			DaysToAdd       *int               `json:"days_to_add"`
			ExpiresAt       *time.Time         `json:"expires_at"`
			Lifetime        *bool              `json:"lifetime"`
			QuotaLimitGB    *float64           `json:"quota_limit_gb"`
			QuotaResetCycle *string            `json:"quota_reset_cycle"`
			PolicyMode      *string            `json:"policy_mode"`
			PolicyOverrides *map[string]bool   `json:"policy_overrides"`
			PolicyIDs       *[]string          `json:"policy_ids"`
			CustomProxied   *[]string          `json:"custom_proxied"`
			CustomDirect    *[]string          `json:"custom_direct"`
			CustomBlocked   *[]string          `json:"custom_blocked"`
			CustomRecords   *map[string]string `json:"custom_records"`
			Note            *string            `json:"note"`
			Enabled         *bool              `json:"enabled"`
			SyncMode        *string            `json:"sync_mode"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeProblem(w, http.StatusBadRequest, "Invalid Request", err.Error())
			return
		}
		updated, uErr := a.clients.UpdateClient(id, service.UpdateClientRequest{
			Name:              req.DisplayName,
			UUID:              req.UUID,
			Enabled:           req.Enabled,
			AllowedIPs:        req.AllowedIPs,
			Days:              req.Days,
			DaysToAdd:         req.DaysToAdd,
			ExpiresAt:         req.ExpiresAt,
			Lifetime:          req.Lifetime,
			TrafficLimitGB:    req.QuotaLimitGB,
			TrafficResetCycle: req.QuotaResetCycle,
			PolicyMode:        req.PolicyMode,
			PolicyOverrides:   req.PolicyOverrides,
			CustomPolicies:    req.PolicyIDs,
			CustomProxied:     req.CustomProxied,
			CustomDirect:      req.CustomDirect,
			CustomBlocked:     req.CustomBlocked,
			CustomRecords:     req.CustomRecords,
			Note:              req.Note,
			SyncMode:          req.SyncMode,
		})
		if uErr != nil {
			writeProblem(w, httpx.ClientErrorStatus(uErr), "Update Failed", uErr.Error())
			return
		}
		httpx.WriteJSON(w, http.StatusOK, a.toV2DTO(updated, time.Now()))

	case http.MethodDelete:
		if err := a.clients.DeleteClient(id); err != nil {
			writeProblem(w, httpx.ClientErrorStatus(err), "Delete Failed", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, PUT, PATCH, DELETE")
	}
}

func (a *Router) handleV2Policies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		catalog := matcher.PolicyCatalog()
		items := make([]map[string]any, 0, len(catalog))
		for _, meta := range catalog {
			items = append(items, map[string]any{
				"key":          meta.Key,
				"name":         meta.Name,
				"category":     meta.Category,
				"description":  meta.Description,
				"domain_count": meta.DomainCount,
				"enabled":      a.matcher.IsRuleEnabled(meta.Name),
			})
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"items":   items,
			"catalog": catalog,
		})
	case http.MethodPost:
		var req struct {
			Key     string `json:"key"`
			Enabled bool   `json:"enabled"`
		}
		if err := decodeStrict(r, &req); err != nil {
			writeProblem(w, http.StatusBadRequest, "Invalid Request", err.Error())
			return
		}
		name, ok := matcher.PresetRuleKeys[req.Key]
		if !ok {
			writeProblem(w, http.StatusNotFound, "Not Found", "unknown policy key")
			return
		}
		a.matcher.SetRuleEnabled(name, req.Enabled)
		_ = a.db.SavePolicy(database.Policy{Key: req.Key, Name: name, Enabled: req.Enabled})
		a.cache.Flush()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"key": req.Key, "name": name, "enabled": req.Enabled})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

func (a *Router) handleV2BackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	bundle, err := service.ExportEncryptedBackup(a.db)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Export Failed", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="powergamesdns-backup-%s.pgdnsbak"`, time.Now().UTC().Format("20060102-150405")))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(bundle)
	}
}

func (a *Router) handleV2BackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	bundle, err := io.ReadAll(r.Body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Read Error", err.Error())
		return
	}
	payload, err := service.ImportEncryptedBackup(a.db, bundle)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Restore Failed", err.Error())
		return
	}
	_ = a.clients.SetAllowAll(payload.AllowAll)
	_ = a.clients.ReloadCache()
	if payload.Rules != nil {
		for k, en := range payload.Rules.Overrides {
			if name, ok := matcher.PresetRuleKeys[k]; ok {
				a.matcher.SetRuleEnabled(name, en)
			}
		}
		a.matcher.SetCustomRules(payload.Rules.CustomProxied, payload.Rules.CustomBlocked, payload.Rules.CustomDirect, payload.Rules.CustomRecords)
	}
	a.cache.Flush()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"status":           "restored",
		"clients_restored": len(payload.Clients),
		"policies_applied": len(payload.Policies),
	})
}

func (a *Router) handleV2UpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	res, err := service.CheckForUpdate(service.DefaultGitHubRepo)
	if err != nil {
		writeProblem(w, http.StatusBadGateway, "Update Check Failed", err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, res)
}
