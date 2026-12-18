package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/control"
	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/crypto"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
	"github.com/ImNixar/PowerGamesDNS/internal/service"
	"github.com/ImNixar/PowerGamesDNS/internal/version"
)

type daemonControl struct {
	db           *database.DB
	settings     *database.ServerSettings
	dnsCfg       *database.DNSSettings
	sniCfg       *database.SNIProxySettings
	tlsSettings  *database.TLSSettings
	subSettings  *database.SubscriptionSettings
	authSettings *database.AuthSettings
	clients      *service.ClientService
	stats        *service.StatsService
	matcher      *matcher.Matcher
	cache        *cache.Cache
	bench        *service.BenchmarkRunner
	sessions     *service.SessionManager
	lockouts     *service.LoginAttemptTracker
	verifyTOTP   func(string) error
}

func (d *daemonControl) Status() (control.StatusResponse, error) {
	return control.StatusResponse{
		Version:   version.Short(),
		PublicIP:  d.settings.GetPublicIP(),
		AdminPath: d.settings.GetAdminPath(),
		WebPort:   d.settings.GetWebPort(),
		APIBind:   d.settings.GetAPIBind(),
		Domain:    d.tlsSettings.GetDomain(),
		Stats:     d.stats.GetLiveStats(),
	}, nil
}

func (d *daemonControl) ListClients() ([]control.ClientSummary, error) {
	views, err := d.clients.ListClientViews(time.Now())
	if err != nil {
		return nil, err
	}
	out := make([]control.ClientSummary, len(views))
	for i, v := range views {
		out[i] = control.ClientSummary{
			ID:             v.ID,
			Name:           v.Name,
			AllowedIPs:     v.AllowedIPs,
			Enabled:        v.Enabled,
			TrafficLimitGB: v.TrafficLimitGB,
			UsedBytes:      v.TrafficUsedBytes,
			ExpiresAt:      v.ExpiresAt,
		}
	}
	return out, nil
}

func (d *daemonControl) CreateClient(req control.CreateClientRequest) (control.ClientSummary, error) {
	c, err := d.clients.ProvisionClient(service.ProvisionRequest{
		Name:           req.Name,
		Days:           req.Days,
		AllowedIPs:     req.AllowedIPs,
		TrafficLimitGB: req.LimitGB,
		SyncMode:       req.SyncMode,
	})
	if err != nil {
		return control.ClientSummary{}, err
	}
	return control.ClientSummary{
		ID:             c.ID,
		Name:           c.Name,
		AllowedIPs:     c.AllowedIPs,
		Enabled:        c.Enabled,
		TrafficLimitGB: c.TrafficLimitGB,
		ExpiresAt:      c.ExpiresAt,
		Token:          c.Token,
		RegisterSecret: c.RegisterSecret,
	}, nil
}

func (d *daemonControl) DeleteClient(id string) error {
	return d.clients.DeleteClient(id)
}

func (d *daemonControl) ListPolicies() ([]control.PolicyItem, error) {
	cat := matcher.PolicyCatalog()
	out := make([]control.PolicyItem, len(cat))
	for i, m := range cat {
		out[i] = control.PolicyItem{
			Key:     m.Key,
			Name:    m.Name,
			Enabled: d.matcher.IsRuleEnabled(m.Name),
		}
	}
	return out, nil
}

func (d *daemonControl) TogglePolicy(req control.TogglePolicyRequest) (control.PolicyItem, error) {
	name, ok := matcher.PresetRuleKeys[req.Key]
	if !ok {
		return control.PolicyItem{}, fmt.Errorf("unknown policy key %q", req.Key)
	}
	d.matcher.SetRuleEnabled(name, req.Enabled)
	if err := d.db.SavePolicy(database.Policy{Key: req.Key, Name: name, Enabled: req.Enabled}); err != nil {
		return control.PolicyItem{}, err
	}
	d.cache.Flush()
	return control.PolicyItem{Key: req.Key, Name: name, Enabled: req.Enabled}, nil
}

func (d *daemonControl) FlushCache() error {
	d.cache.Flush()
	return nil
}

func (d *daemonControl) StartBenchmark() (bool, error) {
	return d.bench.Start(), nil
}

func (d *daemonControl) GetSettings() (control.SettingsSummary, error) {
	return control.SettingsSummary{
		PublicIP:    d.settings.GetPublicIP(),
		WebPort:     d.settings.GetWebPort(),
		APIBind:     d.settings.GetAPIBind(),
		APIKey:      d.settings.GetAPIKey(),
		AdminPath:   d.settings.GetAdminPath(),
		Domain:      d.tlsSettings.GetDomain(),
		TOTPEnabled: d.authSettings.IsTOTPEnabled(),
	}, nil
}

func (d *daemonControl) RotateAPIKey(req control.TOTPAuthRequest) (string, error) {
	_, storedHash, _ := d.settings.GetAdminCredentials()
	if !crypto.VerifyPassword(storedHash, req.CurrentPassword) {
		return "", fmt.Errorf("invalid current password")
	}
	if d.authSettings.IsTOTPEnabled() && d.verifyTOTP != nil {
		if err := d.verifyTOTP(req.TOTPCode); err != nil {
			return "", fmt.Errorf("totp verification failed: %w", err)
		}
	}
	key, err := crypto.GenerateAPIKey()
	if err != nil {
		return "", err
	}
	if err := d.settings.UpdateAndPersist(d.db, func(s *database.ServerSettings) {
		s.APIKey = key
	}); err != nil {
		return "", err
	}
	return key, nil
}

func (d *daemonControl) SetPanelPort(port int) error {
	owners := []netutil.PortOwner{
		{Name: "DNS", Port: d.dnsCfg.Port, Live: d.dnsCfg.Enabled},
		{Name: "DoT", Port: d.dnsCfg.DOTPort, Live: d.dnsCfg.Enabled && d.tlsSettings.GetDomain() != ""},
		{Name: "DoH", Port: d.dnsCfg.DOHPort, Live: d.dnsCfg.Enabled && d.tlsSettings.GetDomain() != ""},
		{Name: "SNI-HTTP", Port: d.sniCfg.HTTPPort, Live: d.sniCfg.Enabled},
		{Name: "SNI-HTTPS", Port: d.sniCfg.HTTPSPort, Live: d.sniCfg.Enabled},
	}
	if _, err := netutil.ValidatePort(port, owners); err != nil {
		return err
	}
	if err := netutil.ProbeBind(d.settings.GetBindHost(), port); err != nil {
		return fmt.Errorf("port %d unavailable: %w", port, err)
	}
	if err := d.settings.PersistWebPort(d.db, port); err != nil {
		return err
	}
	sub := d.subSettings.Snapshot()
	if !sub.PortExplicit && sub.UsePanelCertificate {
		_ = d.subSettings.Apply(d.db, func(s *database.SubscriptionSettings) {
			s.Port = port
		})
	}
	return nil
}

func (d *daemonControl) ClearLockouts(ip string) error {
	d.lockouts.ClearIP(strings.TrimSpace(ip))
	return nil
}

func (d *daemonControl) ChangeAdmin(req control.ChangeAdminRequest) error {
	curUser, storedHash, _ := d.settings.GetAdminCredentials()
	if !crypto.VerifyPassword(storedHash, req.CurrentPassword) {
		return fmt.Errorf("invalid current password")
	}
	if d.authSettings.IsTOTPEnabled() && d.verifyTOTP != nil {
		if err := d.verifyTOTP(req.TOTPCode); err != nil {
			return fmt.Errorf("totp verification failed: %w", err)
		}
	}
	nextUser := strings.TrimSpace(req.NewUsername)
	if nextUser == "" {
		nextUser = curUser
	}
	if err := crypto.ValidatePasswordStrength(req.NewPassword, nextUser); err != nil {
		return err
	}
	nextHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		return err
	}
	if err := d.settings.UpdateAndPersist(d.db, func(s *database.ServerSettings) {
		s.AdminUsername = nextUser
		s.AdminPassword = nextHash
		s.AdminPasswordWeak = false
	}); err != nil {
		return err
	}
	d.sessions.DeleteAll()
	return nil
}

func (d *daemonControl) EmergencyResetAdmin(req control.ResetAdminRequest) error {
	curUser, _, _ := d.settings.GetAdminCredentials()
	if err := crypto.ValidatePasswordStrength(req.NewPassword, curUser); err != nil {
		return err
	}
	nextHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		return err
	}
	if err := d.settings.UpdateAndPersist(d.db, func(s *database.ServerSettings) {
		s.AdminPassword = nextHash
		s.AdminPasswordWeak = false
	}); err != nil {
		return err
	}
	if err := d.authSettings.DisableTOTP(d.db); err != nil {
		return err
	}
	d.sessions.DeleteAll()
	return nil
}
