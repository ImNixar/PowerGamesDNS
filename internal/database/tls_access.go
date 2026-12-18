package database

// Snapshot returns a thread-safe copy of TLSSettings.
func (t *TLSSettings) Snapshot() TLSSettingsSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return TLSSettingsSnapshot{
		AutoCert:     t.AutoCert,
		Domain:       t.Domain,
		DoTDomain:    t.DoTDomain,
		Email:        t.Email,
		CertPath:     t.CertPath,
		KeyPath:      t.KeyPath,
		PanelHTTPS:   t.PanelHTTPS,
		RedirectPort: t.RedirectPort,
	}
}

func (t *TLSSettings) GetDomain() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.Domain
}

func (t *TLSSettings) GetDoTDomain() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.DoTDomain
}

func (t *TLSSettings) GetEmail() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.Email
}

func (t *TLSSettings) GetCertPaths() (certPath, keyPath string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.CertPath, t.KeyPath
}

func (t *TLSSettings) UpdateAndPersist(db *DB, mutate func(*TLSSettings)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	backup := TLSSettings{
		AutoCert:     t.AutoCert,
		Domain:       t.Domain,
		DoTDomain:    t.DoTDomain,
		Email:        t.Email,
		CertPath:     t.CertPath,
		KeyPath:      t.KeyPath,
		PanelHTTPS:   t.PanelHTTPS,
		RedirectPort: t.RedirectPort,
	}
	mutate(t)
	if err := db.SetSetting("tls", t); err != nil {
		t.AutoCert = backup.AutoCert
		t.Domain = backup.Domain
		t.DoTDomain = backup.DoTDomain
		t.Email = backup.Email
		t.CertPath = backup.CertPath
		t.KeyPath = backup.KeyPath
		t.PanelHTTPS = backup.PanelHTTPS
		t.RedirectPort = backup.RedirectPort
		return err
	}
	return nil
}

func (t *TLSSettings) SetACME(db *DB, autoCert bool, domain, email string) error {
	return t.UpdateAndPersist(db, func(s *TLSSettings) {
		s.AutoCert = autoCert
		s.Domain = domain
		s.Email = email
		if domain != "" {
			s.PanelHTTPS = true
		}
	})
}

func (t *TLSSettings) SetDoTDomain(db *DB, dotDomain string) error {
	return t.UpdateAndPersist(db, func(s *TLSSettings) {
		s.DoTDomain = dotDomain
	})
}

func (t *TLSSettings) SetCertPaths(db *DB, certPath, keyPath string) error {
	return t.UpdateAndPersist(db, func(s *TLSSettings) {
		s.CertPath = certPath
		s.KeyPath = keyPath
	})
}
