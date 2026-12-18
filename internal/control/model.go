package control

import (
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/service"
)

const (
	DefaultSocketPath = "/run/powergamesdns/control.sock"
	HeaderVersion     = "X-PowerGamesDNS-Control-Version"
	ProtocolVersion   = "v1"
)

// ErrorPayload is returned on control-socket failures.
type ErrorPayload struct {
	Status  int    `json:"status"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// StatusResponse summarizes daemon health for CLI/TUI clients.
type StatusResponse struct {
	Version   string            `json:"version"`
	PublicIP  string            `json:"public_ip"`
	AdminPath string            `json:"admin_path"`
	WebPort   int               `json:"web_port"`
	APIBind   string            `json:"api_bind"`
	Domain    string            `json:"domain"`
	Stats     service.LiveStats `json:"stats"`
}

// ClientSummary is a safe subscriber summary over the local control socket.
type ClientSummary struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	AllowedIPs     []string  `json:"allowed_ips"`
	Enabled        bool      `json:"enabled"`
	TrafficLimitGB float64   `json:"traffic_limit_gb"`
	UsedBytes      uint64    `json:"used_bytes"`
	ExpiresAt      time.Time `json:"expires_at"`
	Token          string    `json:"token,omitempty"`
	RegisterSecret string    `json:"register_secret,omitempty"`
}

// CreateClientRequest provisions a subscriber from the TUI.
type CreateClientRequest struct {
	Name       string   `json:"name"`
	Days       int      `json:"days"`
	AllowedIPs []string `json:"allowed_ips"`
	LimitGB    float64  `json:"limit_gb"`
	SyncMode   string   `json:"sync_mode,omitempty"`
}

// PolicyItem represents a toggleable policy preset.
type PolicyItem struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// TogglePolicyRequest enables or disables a preset.
type TogglePolicyRequest struct {
	Key     string `json:"key"`
	Enabled bool   `json:"enabled"`
}

// SettingsSummary exposes root-local settings including the master API key.
type SettingsSummary struct {
	PublicIP    string `json:"public_ip"`
	WebPort     int    `json:"web_port"`
	APIBind     string `json:"api_bind"`
	APIKey      string `json:"api_key"`
	AdminPath   string `json:"admin_path"`
	Domain      string `json:"domain"`
	TOTPEnabled bool   `json:"totp_enabled"`
}

// TOTPAuthRequest carries current operator password + optional TOTP code for privileged mutations.
type TOTPAuthRequest struct {
	CurrentPassword string `json:"current_password"`
	TOTPCode        string `json:"totp_code,omitempty"`
}

// PanelPortRequest persists a new panel web port.
type PanelPortRequest struct {
	Port int `json:"port"`
}

// ChangeAdminRequest updates operator username/password.
type ChangeAdminRequest struct {
	CurrentPassword string `json:"current_password"`
	NewUsername     string `json:"new_username,omitempty"`
	NewPassword     string `json:"new_password"`
	TOTPCode        string `json:"totp_code,omitempty"`
}

// ResetAdminRequest performs emergency admin credential reset + 2FA disable over root control socket.
type ResetAdminRequest struct {
	NewPassword string `json:"new_password"`
}

// UnlockRequest clears login lockouts for ip (or all IPs if empty).
type UnlockRequest struct {
	IP string `json:"ip,omitempty"`
}
