package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var ErrQuestionMismatch = errors.New("upstream response question does not match query")

const (
	defaultHedgeDelay    = 40 * time.Millisecond
	circuitFailThreshold = 5
	circuitCooldown      = 20 * time.Second
	maxDoHResponseBytes  = 64 * 1024
)

// UpstreamStat reports per-upstream runtime health and EWMA latency.
type UpstreamStat struct {
	Address     string  `json:"address"`
	Protocol    string  `json:"protocol"`
	LatencyMs   float64 `json:"latency_ms"`
	LatencyNs   int64   `json:"latency_ns"`
	Hits        uint64  `json:"hits"`
	Errors      uint64  `json:"errors"`
	Healthy     bool    `json:"healthy"`
	CircuitOpen bool    `json:"circuit_open"`
}

type upstreamProto string

const (
	protoUDP upstreamProto = "udp"
	protoTCP upstreamProto = "tcp"
	protoDoT upstreamProto = "dot"
	protoDoH upstreamProto = "doh"
)

type upstreamTarget struct {
	raw        string
	proto      upstreamProto
	dialAddr   string // host:port for UDP/TCP/DoT
	serverName string // TLS SNI for DoT
	dohURL     string // full URL for DoH
}

type upstreamHealth struct {
	avgLatency  time.Duration
	hits        uint64
	errors      uint64
	consecFails int
	openUntil   time.Time
	lastUpdated time.Time
}

// UpstreamPool manages multi-protocol DNS upstreams (UDP, TCP, DoT, DoH) with circuit breaking and hedged racing.
type UpstreamPool struct {
	mu         sync.RWMutex
	targets    []upstreamTarget
	stats      map[string]*upstreamHealth
	raceMode   string // "hedged", "race", "sequential"
	hedgeDelay time.Duration
	timeout    time.Duration
	ecsPrefix  *net.IPNet
	ecsIP      net.IP
	ecsFamily  uint16
	ecsMask    uint8

	udpClient  *dns.Client
	tcpClient  *dns.Client
	dotClient  *dns.Client
	httpClient *http.Client
}

// NewUpstreamPool initializes an UpstreamPool from raw upstream strings.
// Supported forms: "1.1.1.1", "1.1.1.1:53", "tcp://8.8.8.8:53", "tls://1.1.1.1:853", "https://dns.google/dns-query".
func NewUpstreamPool(upstreams []string, timeout time.Duration, raceMode string, hedgeDelay time.Duration, ecsClientIP string) *UpstreamPool {
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	if hedgeDelay <= 0 {
		hedgeDelay = defaultHedgeDelay
	}
	switch strings.ToLower(strings.TrimSpace(raceMode)) {
	case "race", "sequential", "hedged":
		raceMode = strings.ToLower(strings.TrimSpace(raceMode))
	default:
		raceMode = "hedged"
	}

	p := &UpstreamPool{
		stats:      make(map[string]*upstreamHealth),
		raceMode:   raceMode,
		hedgeDelay: hedgeDelay,
		timeout:    timeout,
		udpClient:  &dns.Client{Net: "udp", Timeout: timeout},
		tcpClient:  &dns.Client{Net: "tcp", Timeout: timeout},
		dotClient:  &dns.Client{Net: "tcp-tls", Timeout: timeout, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		httpClient: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     60 * time.Second,
				ForceAttemptHTTP2:   true,
			},
		},
	}
	p.SetECS(ecsClientIP)
	p.SetUpstreams(upstreams)
	return p
}

// SetECS configures optional EDNS Client Subnet forwarding (masked /24 IPv4, /56 IPv6).
func (p *UpstreamPool) SetECS(rawIP string) {
	ip := parseECSClientIP(rawIP)
	p.mu.Lock()
	defer p.mu.Unlock()
	if ip == nil {
		p.ecsIP = nil
		p.ecsFamily = 0
		p.ecsMask = 0
		return
	}
	if v4 := ip.To4(); v4 != nil {
		p.ecsIP = v4.Mask(net.CIDRMask(24, 32))
		p.ecsFamily = 1
		p.ecsMask = 24
	} else {
		p.ecsIP = ip.To16().Mask(net.CIDRMask(56, 128))
		p.ecsFamily = 2
		p.ecsMask = 56
	}
}

func parseECSClientIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return nil
	}
	return net.ParseIP(addr.String())
}

// SetUpstreams normalizes and updates the configured upstreams while retaining stats for unchanged servers.
func (p *UpstreamPool) SetUpstreams(rawList []string) {
	targets := normalizeUpstreams(rawList)
	if len(targets) == 0 {
		targets = normalizeUpstreams([]string{"1.1.1.1:53", "8.8.8.8:53"})
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.targets = targets
	nextStats := make(map[string]*upstreamHealth, len(targets))
	for _, t := range targets {
		if prev, ok := p.stats[t.raw]; ok {
			nextStats[t.raw] = prev
		} else {
			nextStats[t.raw] = &upstreamHealth{avgLatency: 12 * time.Millisecond}
		}
	}
	p.stats = nextStats
}

// ListUpstreams returns raw normalized upstream descriptors.
func (p *UpstreamPool) ListUpstreams() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.targets))
	for i, t := range p.targets {
		out[i] = t.raw
	}
	return out
}

// ValidateUpstream reports whether raw is a supported UDP/TCP/DoT/DoH upstream address.
func ValidateUpstream(raw string) (string, bool) {
	t, ok := parseUpstreamTarget(raw)
	if !ok {
		return "", false
	}
	return t.raw, true
}

func normalizeUpstreams(rawList []string) []upstreamTarget {
	seen := make(map[string]struct{})
	var out []upstreamTarget
	for _, entry := range rawList {
		t, ok := parseUpstreamTarget(entry)
		if !ok {
			continue
		}
		if _, dup := seen[t.raw]; dup {
			continue
		}
		seen[t.raw] = struct{}{}
		out = append(out, t)
	}
	return out
}

func parseUpstreamTarget(raw string) (upstreamTarget, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return upstreamTarget{}, false
	}

	if strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || !validUpstreamHost(u.Hostname()) {
			return upstreamTarget{}, false
		}
		if p := u.Port(); p != "" {
			pnum, pErr := strconv.Atoi(p)
			if pErr != nil || pnum < 1 || pnum > 65535 {
				return upstreamTarget{}, false
			}
		}
		return upstreamTarget{raw: s, proto: protoDoH, dohURL: s}, true
	}

	if strings.HasPrefix(s, "tls://") {
		hostPort := strings.TrimPrefix(s, "tls://")
		hp, host, ok := normalizeHostPort(hostPort, "853")
		if !ok {
			return upstreamTarget{}, false
		}
		return upstreamTarget{raw: "tls://" + hp, proto: protoDoT, dialAddr: hp, serverName: host}, true
	}

	if strings.HasPrefix(s, "tcp://") {
		hostPort := strings.TrimPrefix(s, "tcp://")
		hp, _, ok := normalizeHostPort(hostPort, "53")
		if !ok {
			return upstreamTarget{}, false
		}
		return upstreamTarget{raw: "tcp://" + hp, proto: protoTCP, dialAddr: hp}, true
	}

	s = strings.TrimPrefix(s, "udp://")
	hp, _, ok := normalizeHostPort(s, "53")
	if !ok {
		return upstreamTarget{}, false
	}
	return upstreamTarget{raw: hp, proto: protoUDP, dialAddr: hp}, true
}

func normalizeHostPort(s, defaultPort string) (hostPort, host string, ok bool) {
	if strings.ContainsAny(s, " \t\r\n/\\") {
		return "", "", false
	}
	h, port, err := net.SplitHostPort(s)
	if err != nil {
		if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil && (!strings.ContainsAny(s, "[]") || (strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"))) {
			h = ip.String()
			port = defaultPort
		} else {
			if strings.ContainsAny(s, ":[]") {
				return "", "", false
			}
			h = s
			port = defaultPort
		}
	}
	pnum, err := strconv.Atoi(port)
	if err != nil || pnum < 1 || pnum > 65535 {
		return "", "", false
	}
	if !validUpstreamHost(h) {
		return "", "", false
	}
	return net.JoinHostPort(h, strconv.Itoa(pnum)), h, true
}

func validUpstreamHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsUnspecified()
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	trimmed := strings.TrimSuffix(host, ".")
	if trimmed == "" || strings.HasPrefix(trimmed, ".") || strings.Contains(trimmed, "..") {
		return false
	}
	labels := strings.Split(trimmed, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			isAZ := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
			is09 := ch >= '0' && ch <= '9'
			if !isAZ && !is09 && ch != '-' {
				return false
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	hasLetter := false
	for i := 0; i < len(tld); i++ {
		ch := tld[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			hasLetter = true
			break
		}
	}
	return hasLetter
}

// Exchange resolves req using hedged racing, full parallel racing, or sequential fallback.
func (p *UpstreamPool) Exchange(req *dns.Msg) (*dns.Msg, error) {
	if req == nil || len(req.Question) != 1 {
		return nil, errors.New("invalid dns request")
	}
	prepared := p.attachECS(req)

	p.mu.RLock()
	ordered := p.orderedTargetsLocked(time.Now())
	mode := p.raceMode
	timeout := p.timeout
	hedge := p.hedgeDelay
	p.mu.RUnlock()

	if len(ordered) == 0 {
		return nil, errors.New("no DNS upstreams configured")
	}
	if len(ordered) == 1 || mode == "sequential" {
		return p.exchangeSequential(prepared, ordered, timeout)
	}
	if mode == "race" {
		return p.exchangeRacing(prepared, ordered, timeout, 0)
	}
	return p.exchangeRacing(prepared, ordered, timeout, hedge)
}

func (p *UpstreamPool) orderedTargetsLocked(now time.Time) []upstreamTarget {
	type scored struct {
		t       upstreamTarget
		open    bool
		latency time.Duration
	}
	list := make([]scored, 0, len(p.targets))
	for _, t := range p.targets {
		st := p.stats[t.raw]
		open := st != nil && now.Before(st.openUntil)
		lat := 12 * time.Millisecond
		if st != nil {
			lat = st.avgLatency
		}
		list = append(list, scored{t: t, open: open, latency: lat})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].open != list[j].open {
			return !list[i].open // healthy first
		}
		return list[i].latency < list[j].latency
	})
	out := make([]upstreamTarget, len(list))
	for i, s := range list {
		out[i] = s.t
	}
	return out
}

type raceResult struct {
	resp *dns.Msg
	err  error
}

func (p *UpstreamPool) exchangeRacing(req *dns.Msg, targets []upstreamTarget, timeout, hedgeDelay time.Duration) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ch := make(chan raceResult, len(targets))
	launch := func(t upstreamTarget) {
		msgCopy := req.Copy()
		start := time.Now()
		resp, err := p.queryOne(ctx, msgCopy, t)
		if err == nil || !errors.Is(err, context.Canceled) {
			p.recordStat(t.raw, time.Since(start), err == nil && usableRcode(resp))
		}
		ch <- raceResult{resp: resp, err: err}
	}

	// Launch primary immediately; hedge secondary targets if hedgeDelay > 0.
	if hedgeDelay <= 0 {
		for _, t := range targets {
			go launch(t)
		}
	} else {
		go launch(targets[0])
		go func() {
			timer := time.NewTimer(hedgeDelay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				for _, t := range targets[1:] {
					go launch(t)
				}
			}
		}()
	}

	var fallback *dns.Msg
	var lastErr error
	expected := len(targets)
	received := 0

	for received < expected {
		select {
		case res := <-ch:
			received++
			if res.err == nil && usableRcode(res.resp) {
				cancel()
				return res.resp, nil
			}
			if res.resp != nil && fallback == nil {
				fallback = res.resp
			}
			if res.err != nil {
				lastErr = res.err
			}
		case <-ctx.Done():
			if fallback != nil {
				return fallback, nil
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all upstreams failed")
}

func (p *UpstreamPool) exchangeSequential(req *dns.Msg, targets []upstreamTarget, timeout time.Duration) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var fallback *dns.Msg
	var lastErr error
	for i, t := range targets {
		if i > 0 && ctx.Err() != nil {
			break
		}
		start := time.Now()
		resp, err := p.queryOne(ctx, req.Copy(), t)
		ok := err == nil && usableRcode(resp)
		p.recordStat(t.raw, time.Since(start), ok)
		if ok {
			return resp, nil
		}
		if resp != nil && fallback == nil {
			fallback = resp
		}
		if err != nil {
			lastErr = err
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all upstreams failed")
}

func (p *UpstreamPool) queryOne(ctx context.Context, req *dns.Msg, t upstreamTarget) (*dns.Msg, error) {
	var resp *dns.Msg
	var err error

	switch t.proto {
	case protoDoH:
		resp, err = p.queryDoH(ctx, req, t.dohURL)
	case protoDoT:
		c := &dns.Client{
			Net:       "tcp-tls",
			Timeout:   p.timeout,
			TLSConfig: &tls.Config{ServerName: t.serverName, MinVersion: tls.VersionTLS12},
		}
		resp, _, err = c.ExchangeContext(ctx, req, t.dialAddr)
	case protoTCP:
		resp, _, err = p.tcpClient.ExchangeContext(ctx, req, t.dialAddr)
	default:
		resp, _, err = p.udpClient.ExchangeContext(ctx, req, t.dialAddr)
		if err == nil && resp != nil && resp.Truncated {
			if tcpResp, _, tcpErr := p.tcpClient.ExchangeContext(ctx, req.Copy(), t.dialAddr); tcpErr == nil && tcpResp != nil {
				resp = tcpResp
			}
		}
	}

	if err != nil {
		return nil, err
	}
	if !answersTheQuestion(req, resp) {
		return nil, ErrQuestionMismatch
	}
	return resp, nil
}

func (p *UpstreamPool) queryDoH(ctx context.Context, req *dns.Msg, endpoint string) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh upstream HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHResponseBytes))
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return out, nil
}

func answersTheQuestion(req, resp *dns.Msg) bool {
	if req == nil || resp == nil || len(req.Question) != 1 || len(resp.Question) != 1 {
		return false
	}
	asked := req.Question[0]
	got := resp.Question[0]
	return asked.Qtype == got.Qtype &&
		asked.Qclass == got.Qclass &&
		strings.EqualFold(asked.Name, got.Name)
}

func usableRcode(resp *dns.Msg) bool {
	if resp == nil || resp.Truncated {
		return false
	}
	return resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError
}

func (p *UpstreamPool) recordStat(raw string, latency time.Duration, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, exists := p.stats[raw]
	if !exists {
		return
	}
	now := time.Now()
	st.lastUpdated = now
	if ok {
		st.hits++
		st.consecFails = 0
		st.openUntil = time.Time{}
		st.avgLatency = (st.avgLatency*7 + latency*3) / 10
		return
	}
	st.errors++
	st.consecFails++
	if st.consecFails >= circuitFailThreshold {
		st.openUntil = now.Add(circuitCooldown)
	}
}

func (p *UpstreamPool) attachECS(req *dns.Msg) *dns.Msg {
	p.mu.RLock()
	ip := p.ecsIP
	fam := p.ecsFamily
	mask := p.ecsMask
	p.mu.RUnlock()

	out := req.Copy()
	if ip == nil {
		return out
	}
	ecsOpt := &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        fam,
		SourceNetmask: mask,
		Address:       ip,
	}
	opt := out.IsEdns0()
	if opt == nil {
		out.SetEdns0(4096, false)
		opt = out.IsEdns0()
	}
	for i, existing := range opt.Option {
		if _, ok := existing.(*dns.EDNS0_SUBNET); ok {
			opt.Option[i] = ecsOpt
			return out
		}
	}
	opt.Option = append(opt.Option, ecsOpt)
	return out
}

// BenchmarkAll probes every upstream concurrently to warm EWMA latency rankings and recover circuits.
func (p *UpstreamPool) BenchmarkAll() []UpstreamStat {
	p.mu.RLock()
	targets := append([]upstreamTarget(nil), p.targets...)
	timeout := p.timeout
	p.mu.RUnlock()

	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(tgt upstreamTarget) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			m := new(dns.Msg)
			m.SetQuestion("cloudflare.com.", dns.TypeA)
			start := time.Now()
			resp, err := p.queryOne(ctx, m, tgt)
			p.recordStat(tgt.raw, time.Since(start), err == nil && usableRcode(resp))
		}(t)
	}
	wg.Wait()
	return p.GetUpstreamStats()
}

// GetUpstreamStats returns a latency-sorted snapshot of upstream health.
func (p *UpstreamPool) GetUpstreamStats() []UpstreamStat {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	out := make([]UpstreamStat, 0, len(p.targets))
	for _, t := range p.targets {
		st := p.stats[t.raw]
		if st == nil {
			continue
		}
		open := now.Before(st.openUntil)
		out = append(out, UpstreamStat{
			Address:     t.raw,
			Protocol:    string(t.proto),
			LatencyMs:   float64(st.avgLatency.Microseconds()) / 1000.0,
			LatencyNs:   st.avgLatency.Nanoseconds(),
			Hits:        st.hits,
			Errors:      st.errors,
			Healthy:     !open,
			CircuitOpen: open,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LatencyNs != out[j].LatencyNs {
			return out[i].LatencyNs < out[j].LatencyNs
		}
		return out[i].Address < out[j].Address
	})
	return out
}
