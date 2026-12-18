package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrTargetMalformed = errors.New("malformed target hostname")
	ErrTargetBlocked   = errors.New("target resolves to blocked or private network")
	ErrTargetSelf      = errors.New("target resolves to local interface address")
)

const selfAddrTTL = 30 * time.Second

var blockedNamespaces = []string{
	"localhost", "local", "internal", "intranet",
	"private", "corp", "lan", "home.arpa", "onion",
}

var blockedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"100::/64",
		"2001:db8::/32",
		"fc00::/7",
		"fe80::/10",
		"fec0::/10",
		"ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

var (
	prefix6to4  = netip.MustParsePrefix("2002::/16")
	prefixNAT64 = netip.MustParsePrefix("64:ff9b::/96")
)

type targetGuard struct {
	mu          sync.Mutex
	selfAddrs   map[netip.Addr]struct{}
	selfRefresh time.Time
	resolver    *net.Resolver
}

func newTargetGuard() *targetGuard {
	return &targetGuard{
		selfAddrs: make(map[netip.Addr]struct{}),
		resolver:  net.DefaultResolver,
	}
}

// NormalizeHostname validates a DNS hostname or rejects obfuscated integer/octal IP literals and local domains.
func NormalizeHostname(raw string) (string, error) {
	h := strings.TrimSpace(strings.TrimSuffix(raw, "."))
	h = strings.ToLower(h)
	if h == "" || len(h) > 253 {
		return "", ErrTargetMalformed
	}
	if addr, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		if IsBlockedAddr(addr) {
			return "", ErrTargetBlocked
		}
		return addr.Unmap().String(), nil
	}

	labels := strings.Split(h, ".")
	allNumeric := true
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", ErrTargetMalformed
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", ErrTargetMalformed
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			isAZ := ch >= 'a' && ch <= 'z'
			is09 := ch >= '0' && ch <= '9'
			if !isAZ && !is09 && ch != '-' && ch != '_' {
				return "", ErrTargetMalformed
			}
			if !is09 && ch != 'x' && !(ch >= 'a' && ch <= 'f') {
				allNumeric = false
			}
		}
		if _, err := strconv.ParseUint(lbl, 0, 64); err != nil {
			allNumeric = false
		}
	}
	if allNumeric {
		return "", ErrTargetMalformed
	}
	for _, ns := range blockedNamespaces {
		if h == ns || strings.HasSuffix(h, "."+ns) {
			return "", ErrTargetBlocked
		}
	}
	return h, nil
}

// IsBlockedAddr checks whether addr falls inside loopback, private, link-local, documentation, or special-use ranges.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	if prefix6to4.Contains(addr) {
		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		if IsBlockedAddr(embedded) {
			return true
		}
	}
	if prefixNAT64.Contains(addr) {
		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if IsBlockedAddr(embedded) {
			return true
		}
	}
	return false
}

func (g *targetGuard) isSelf(addr netip.Addr) bool {
	addr = addr.Unmap()
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Since(g.selfRefresh) > selfAddrTTL {
		next := make(map[netip.Addr]struct{})
		if ifAddrs, err := net.InterfaceAddrs(); err == nil {
			for _, ia := range ifAddrs {
				switch v := ia.(type) {
				case *net.IPNet:
					if a, ok := netip.AddrFromSlice(v.IP); ok {
						next[a.Unmap()] = struct{}{}
					}
				case *net.IPAddr:
					if a, ok := netip.AddrFromSlice(v.IP); ok {
						next[a.Unmap()] = struct{}{}
					}
				}
			}
		}
		g.selfAddrs = next
		g.selfRefresh = time.Now()
	}
	_, hit := g.selfAddrs[addr]
	return hit
}

func (g *targetGuard) vet(addr netip.Addr) error {
	if IsBlockedAddr(addr) {
		return ErrTargetBlocked
	}
	if g.isSelf(addr) {
		return ErrTargetSelf
	}
	return nil
}

func (g *targetGuard) resolve(ctx context.Context, rawHost string) ([]netip.Addr, error) {
	host, err := NormalizeHostname(rawHost)
	if err != nil {
		return nil, err
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if err := g.vet(addr); err != nil {
			return nil, err
		}
		return []netip.Addr{addr}, nil
	}

	ips, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}

	vetted := make([]netip.Addr, 0, len(ips))
	for _, a := range ips {
		a = a.Unmap()
		if err := g.vet(a); err != nil {
			return nil, err
		}
		vetted = append(vetted, a)
	}
	return vetted, nil
}
