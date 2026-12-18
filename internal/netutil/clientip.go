package netutil

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

var (
	proxyMu      sync.RWMutex
	trustedCIDRs []netip.Prefix
)

// SetTrustedProxies configures CIDRs/IPs whose X-Forwarded-For and X-Real-IP headers are trusted.
// Passing an empty slice disables forwarding-header trust completely.
func SetTrustedProxies(cidrs []string) error {
	var parsed []netip.Prefix
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				return err
			}
			parsed = append(parsed, pfx.Masked())
		} else {
			addr, err := netip.ParseAddr(raw)
			if err != nil {
				return err
			}
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			parsed = append(parsed, netip.PrefixFrom(addr, bits))
		}
	}
	proxyMu.Lock()
	trustedCIDRs = parsed
	proxyMu.Unlock()
	return nil
}

// PeerIP returns the normalized immediate TCP peer IP from r.RemoteAddr.
func PeerIP(r *http.Request) string {
	return NormalizeAddr(r.RemoteAddr)
}

// NormalizeAddr extracts and normalizes an IP (strips port, brackets, zone, IPv4-in-IPv6).
func NormalizeAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	return raw
}

func isTrustedProxy(ip netip.Addr) bool {
	ip = ip.Unmap()
	proxyMu.RLock()
	defer proxyMu.RUnlock()
	for _, pfx := range trustedCIDRs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP returns the logical client IP, trusting forwarding headers only when the immediate TCP peer is trusted.
func ClientIP(r *http.Request) string {
	peerStr := PeerIP(r)
	peerAddr, err := netip.ParseAddr(peerStr)
	if err != nil || !isTrustedProxy(peerAddr) {
		return peerStr
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := NormalizeAddr(parts[i])
			addr, err := netip.ParseAddr(cand)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !isTrustedProxy(addr) {
				return addr.String()
			}
		}
	}

	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		cand := NormalizeAddr(xrip)
		if addr, err := netip.ParseAddr(cand); err == nil {
			return addr.Unmap().String()
		}
	}
	return peerStr
}
