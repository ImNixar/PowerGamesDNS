package database

// Snapshot returns a redacted, thread-safe copy of ServerSettings (without AdminPassword).
func (s *ServerSettings) Snapshot() ServerSettingsSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ServerSettingsSnapshot{
		PublicIP:           s.PublicIP,
		BindHost:           s.BindHost,
		WebPort:            s.WebPort,
		AdminUsername:      s.AdminUsername,
		AdminPasswordWeak:  s.AdminPasswordWeak,
		APIKey:             s.APIKey,
		APIBind:            s.APIBind,
		AdminPath:          s.AdminPath,
		SessionIdleMinutes: s.clampIdleLocked(),
		TrustedProxyCIDRs:  append([]string(nil), s.TrustedProxyCIDRs...),
	}
}

func (s *ServerSettings) clampIdleLocked() int {
	if s.SessionIdleMinutes <= 0 {
		return 15
	}
	if s.SessionIdleMinutes < 5 {
		return 5
	}
	if s.SessionIdleMinutes > 1440 {
		return 1440
	}
	return s.SessionIdleMinutes
}

func (s *ServerSettings) GetPublicIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.PublicIP
}

func (s *ServerSettings) GetBindHost() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.BindHost
}

func (s *ServerSettings) GetWebPort() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.WebPort
}

func (s *ServerSettings) GetAPIKey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.APIKey
}

func (s *ServerSettings) GetAPIBind() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.APIBind
}

func (s *ServerSettings) GetAdminPath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.AdminPath
}

func (s *ServerSettings) GetAdminCredentials() (username, passwordHash string, weak bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.AdminUsername, s.AdminPassword, s.AdminPasswordWeak
}

func (s *ServerSettings) GetSessionIdleMinutes() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.clampIdleLocked()
}

func (s *ServerSettings) GetTrustedProxyCIDRs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.TrustedProxyCIDRs...)
}

// UpdateAndPersist mutates ServerSettings under lock and persists to db, rolling back on failure.
func (s *ServerSettings) UpdateAndPersist(db *DB, mutate func(*ServerSettings)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	backup := ServerSettings{
		PublicIP:           s.PublicIP,
		BindHost:           s.BindHost,
		WebPort:            s.WebPort,
		AdminUsername:      s.AdminUsername,
		AdminPassword:      s.AdminPassword,
		AdminPasswordWeak:  s.AdminPasswordWeak,
		APIKey:             s.APIKey,
		APIBind:            s.APIBind,
		AdminPath:          s.AdminPath,
		SessionIdleMinutes: s.SessionIdleMinutes,
		TrustedProxyCIDRs:  append([]string(nil), s.TrustedProxyCIDRs...),
	}
	mutate(s)
	if err := db.SetSetting("server", s); err != nil {
		s.PublicIP = backup.PublicIP
		s.BindHost = backup.BindHost
		s.WebPort = backup.WebPort
		s.AdminUsername = backup.AdminUsername
		s.AdminPassword = backup.AdminPassword
		s.AdminPasswordWeak = backup.AdminPasswordWeak
		s.APIKey = backup.APIKey
		s.APIBind = backup.APIBind
		s.AdminPath = backup.AdminPath
		s.SessionIdleMinutes = backup.SessionIdleMinutes
		s.TrustedProxyCIDRs = backup.TrustedProxyCIDRs
		return err
	}
	return nil
}

// PersistWebPort updates WebPort in BoltDB for next restart without changing the running socket port.
func (s *ServerSettings) PersistWebPort(db *DB, nextPort int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	copyVal := ServerSettings{
		PublicIP:           s.PublicIP,
		BindHost:           s.BindHost,
		WebPort:            nextPort,
		AdminUsername:      s.AdminUsername,
		AdminPassword:      s.AdminPassword,
		AdminPasswordWeak:  s.AdminPasswordWeak,
		APIKey:             s.APIKey,
		APIBind:            s.APIBind,
		AdminPath:          s.AdminPath,
		SessionIdleMinutes: s.SessionIdleMinutes,
		TrustedProxyCIDRs:  append([]string(nil), s.TrustedProxyCIDRs...),
	}
	return db.SetSetting("server", &copyVal)
}
