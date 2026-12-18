package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const defaultLDAPTimeout = 5 * time.Second

// LDAPConfig specifies directory connection and search parameters.
type LDAPConfig struct {
	ServerURL    string
	BindDN       string
	BindPassword string
	BaseDN       string
	UserAttr     string
	Timeout      time.Duration
}

// LDAPAuthenticator validates operator credentials against an LDAP/AD directory.
type LDAPAuthenticator interface {
	Authenticate(cfg LDAPConfig, username, password string) error
}

// GoLDAPAuthenticator implements bind/search/bind over ldap:// or ldaps://.
type GoLDAPAuthenticator struct{}

// Authenticate performs service-bind, escaped-filter search (requiring unique match), and user-bind.
func (GoLDAPAuthenticator) Authenticate(cfg LDAPConfig, username, password string) error {
	if username == "" || password == "" {
		return errors.New("ldap: username and password are required")
	}
	u, err := url.Parse(strings.TrimSpace(cfg.ServerURL))
	if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
		return errors.New("ldap: invalid server URL (must be ldap:// or ldaps://)")
	}
	if strings.TrimSpace(cfg.BaseDN) == "" {
		return errors.New("ldap: base_dn is required")
	}
	attr := strings.TrimSpace(cfg.UserAttr)
	if attr == "" {
		attr = "uid"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultLDAPTimeout
	}

	dialOpts := []ldap.DialOpt{
		ldap.DialWithDialer(&net.Dialer{Timeout: timeout}),
	}
	if u.Scheme == "ldaps" {
		host := u.Hostname()
		dialOpts = append(dialOpts, ldap.DialWithTLSConfig(&tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}))
	}

	conn, err := ldap.DialURL(u.String(), dialOpts...)
	if err != nil {
		return fmt.Errorf("ldap dial: %s", describeConnErr(err))
	}
	defer conn.Close()
	conn.SetTimeout(timeout)

	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
			return fmt.Errorf("ldap service bind: %s", describeConnErr(err))
		}
	} else {
		if err := conn.UnauthenticatedBind(""); err != nil {
			return fmt.Errorf("ldap anonymous bind: %s", describeConnErr(err))
		}
	}

	filter := fmt.Sprintf("(%s=%s)", ldap.EscapeFilter(attr), ldap.EscapeFilter(username))
	searchReq := ldap.NewSearchRequest(
		cfg.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		int(timeout.Seconds()),
		false,
		filter,
		[]string{"dn"},
		nil,
	)
	res, err := conn.Search(searchReq)
	if err != nil {
		return fmt.Errorf("ldap search: %s", describeConnErr(err))
	}
	if len(res.Entries) == 0 {
		return errors.New("ldap: user not found")
	}
	if len(res.Entries) > 1 {
		return errors.New("ldap: multiple matching entries")
	}

	userDN := res.Entries[0].DN
	if err := conn.Bind(userDN, password); err != nil {
		return errors.New("ldap: invalid credentials")
	}
	return nil
}

func describeConnErr(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "connection timed out"
	}
	var lErr *ldap.Error
	if errors.As(err, &lErr) {
		return ldap.LDAPResultCodeMap[lErr.ResultCode]
	}
	return "connection error"
}
