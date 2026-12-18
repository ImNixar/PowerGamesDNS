package database

// Snapshot returns a thread-safe copy of SubscriptionSettings.
func (s *SubscriptionSettings) Snapshot() SubscriptionSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return SubscriptionSnapshot{
		Enabled:             s.Enabled,
		ListenIP:            s.ListenIP,
		Domain:              s.Domain,
		Port:                s.Port,
		URIPath:             s.URIPath,
		Title:               s.Title,
		ThemeCSS:            s.ThemeCSS,
		CertPath:            s.CertPath,
		KeyPath:             s.KeyPath,
		UsePanelCertificate: s.UsePanelCertificate,
		PortExplicit:        s.PortExplicit,
		DefaultSyncMode:     s.DefaultSyncMode,
	}
}

func (s *SubscriptionSettings) IsEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Enabled
}

func (s *SubscriptionSettings) GetPort() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Port
}

func (s *SubscriptionSettings) Apply(db *DB, mutate func(*SubscriptionSettings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	backup := SubscriptionSettings{
		Enabled:             s.Enabled,
		ListenIP:            s.ListenIP,
		Domain:              s.Domain,
		Port:                s.Port,
		URIPath:             s.URIPath,
		Title:               s.Title,
		ThemeCSS:            s.ThemeCSS,
		CertPath:            s.CertPath,
		KeyPath:             s.KeyPath,
		UsePanelCertificate: s.UsePanelCertificate,
		PortExplicit:        s.PortExplicit,
		DefaultSyncMode:     s.DefaultSyncMode,
	}
	mutate(s)
	if err := db.SetSetting("subscription", s); err != nil {
		s.Enabled = backup.Enabled
		s.ListenIP = backup.ListenIP
		s.Domain = backup.Domain
		s.Port = backup.Port
		s.URIPath = backup.URIPath
		s.Title = backup.Title
		s.ThemeCSS = backup.ThemeCSS
		s.CertPath = backup.CertPath
		s.KeyPath = backup.KeyPath
		s.UsePanelCertificate = backup.UsePanelCertificate
		s.PortExplicit = backup.PortExplicit
		s.DefaultSyncMode = backup.DefaultSyncMode
		return err
	}
	return nil
}

// EnsureSubscriptionDefaults populates sensible defaults when no subscription setting is persisted yet.
func EnsureSubscriptionDefaults(db *DB, srv *ServerSettings, tls *TLSSettings) (*SubscriptionSettings, error) {
	sub := &SubscriptionSettings{}
	found, err := db.GetSetting("subscription", sub)
	if err != nil {
		return nil, err
	}
	if found {
		if sub.Title == "" {
			sub.Title = "PowerGamesDNS Portal"
		}
		if sub.DefaultSyncMode == "" {
			sub.DefaultSyncMode = "secret"
		}
		return sub, nil
	}
	sub = &SubscriptionSettings{
		Enabled:             true,
		ListenIP:            srv.GetBindHost(),
		Domain:              tls.GetDomain(),
		Port:                srv.GetWebPort(),
		URIPath:             "/sub/",
		Title:               "PowerGamesDNS Portal",
		UsePanelCertificate: true,
		DefaultSyncMode:     "secret",
	}
	if err := db.SetSetting("subscription", sub); err != nil {
		return nil, err
	}
	return sub, nil
}
