package database

import "time"

// Snapshot returns a redacted AuthSnapshot (without TOTPSecret or LDAPBindPassword).
func (a *AuthSettings) Snapshot() AuthSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	mode := a.LDAPLoginMode
	if mode == "" {
		mode = "local"
	}
	return AuthSnapshot{
		TOTPEnabled:     a.TOTPEnabled,
		TOTPPending:     a.TOTPPending,
		TOTPConfirmedAt: a.TOTPConfirmedAt,
		LDAPEnabled:     a.LDAPEnabled,
		LDAPServerURL:   a.LDAPServerURL,
		LDAPBindDN:      a.LDAPBindDN,
		LDAPBaseDN:      a.LDAPBaseDN,
		LDAPUserAttr:    a.LDAPUserAttr,
		LDAPLoginMode:   mode,
	}
}

func (a *AuthSettings) IsTOTPEnabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.TOTPEnabled && a.TOTPSecret != ""
}

func (a *AuthSettings) GetTOTPSecret() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.TOTPSecret
}

func (a *AuthSettings) GetTOTPPending() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.TOTPPending
}

func (a *AuthSettings) LDAPConfig() (enabled bool, url, bindDN, bindPwd, baseDN, userAttr, mode string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	m := a.LDAPLoginMode
	if m == "" {
		m = "local"
	}
	return a.LDAPEnabled, a.LDAPServerURL, a.LDAPBindDN, a.LDAPBindPassword, a.LDAPBaseDN, a.LDAPUserAttr, m
}

func (a *AuthSettings) updateAndPersist(db *DB, mutate func(*AuthSettings)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	backup := AuthSettings{
		TOTPEnabled:      a.TOTPEnabled,
		TOTPSecret:       a.TOTPSecret,
		TOTPPending:      a.TOTPPending,
		TOTPConfirmedAt:  a.TOTPConfirmedAt,
		LDAPEnabled:      a.LDAPEnabled,
		LDAPServerURL:    a.LDAPServerURL,
		LDAPBindDN:       a.LDAPBindDN,
		LDAPBindPassword: a.LDAPBindPassword,
		LDAPBaseDN:       a.LDAPBaseDN,
		LDAPUserAttr:     a.LDAPUserAttr,
		LDAPLoginMode:    a.LDAPLoginMode,
	}
	mutate(a)
	if err := db.SetSetting("auth", a); err != nil {
		a.TOTPEnabled = backup.TOTPEnabled
		a.TOTPSecret = backup.TOTPSecret
		a.TOTPPending = backup.TOTPPending
		a.TOTPConfirmedAt = backup.TOTPConfirmedAt
		a.LDAPEnabled = backup.LDAPEnabled
		a.LDAPServerURL = backup.LDAPServerURL
		a.LDAPBindDN = backup.LDAPBindDN
		a.LDAPBindPassword = backup.LDAPBindPassword
		a.LDAPBaseDN = backup.LDAPBaseDN
		a.LDAPUserAttr = backup.LDAPUserAttr
		a.LDAPLoginMode = backup.LDAPLoginMode
		return err
	}
	return nil
}

func (a *AuthSettings) SetTOTPPending(db *DB, secret string) error {
	return a.updateAndPersist(db, func(s *AuthSettings) {
		s.TOTPPending = secret
	})
}

func (a *AuthSettings) ConfirmTOTP(db *DB, now time.Time) error {
	return a.updateAndPersist(db, func(s *AuthSettings) {
		s.TOTPSecret = s.TOTPPending
		s.TOTPPending = ""
		s.TOTPEnabled = true
		s.TOTPConfirmedAt = now
	})
}

func (a *AuthSettings) DisableTOTP(db *DB) error {
	return a.updateAndPersist(db, func(s *AuthSettings) {
		s.TOTPEnabled = false
		s.TOTPSecret = ""
		s.TOTPPending = ""
		s.TOTPConfirmedAt = time.Time{}
	})
}

func (a *AuthSettings) SetLDAP(db *DB, enabled bool, url, bindDN, bindPwd, baseDN, userAttr, mode string) error {
	return a.updateAndPersist(db, func(s *AuthSettings) {
		s.LDAPEnabled = enabled
		s.LDAPServerURL = url
		s.LDAPBindDN = bindDN
		if bindPwd != "" {
			s.LDAPBindPassword = bindPwd
		}
		s.LDAPBaseDN = baseDN
		s.LDAPUserAttr = userAttr
		s.LDAPLoginMode = mode
	})
}
