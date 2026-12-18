package dns

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/core/upstream"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/netutil"
)

const (
	rateLimitLogSample = 128
	keepaliveTCPUnits  = 300 // 30s in 100ms units (RFC 7828)
	keepaliveDoTUnits  = 600 // 60s in 100ms units
)

// AccessProvider checks client IP eligibility and allow_all mode.
type AccessProvider interface {
	IsIPAllowed(ip string) (allowed bool, client *database.Client)
	IsAllowAll() bool
}

// QuotaChecker verifies subscriber quota status.
type QuotaChecker interface {
	QuotaExceeded(client *database.Client) bool
}

// TelemetrySink records live DNS query metrics and events.
type TelemetrySink interface {
	RecordQuery()
	RecordLatency(totalMs float64, uncached bool)
	LogQuery(item database.QueryLogItem)
}

// Handler processes DNS queries across UDP, TCP, DoT, and DoH.
type Handler struct {
	mu        sync.RWMutex
	publicIP  string
	matcher   *matcher.Matcher
	cache     *cache.Cache
	upstreams *upstream.UpstreamPool
	access    AccessProvider
	quota     QuotaChecker
	telemetry TelemetrySink
	limiter   *RateLimiter

	totalQueries atomic.Uint64
	limited      atomic.Uint64
}

// NewHandler creates a DNS query pipeline handler and registers the cache's background refresher.
func NewHandler(
	publicIP string,
	m *matcher.Matcher,
	c *cache.Cache,
	u *upstream.UpstreamPool,
	access AccessProvider,
	quota QuotaChecker,
	telemetry TelemetrySink,
	rateLimitQPS int,
) *Handler {
	h := &Handler{
		matcher:   m,
		cache:     c,
		upstreams: u,
		access:    access,
		quota:     quota,
		telemetry: telemetry,
		limiter:   NewRateLimiter(rateLimitQPS),
	}
	h.SetPublicIP(publicIP)
	if c != nil {
		c.SetRefresher(h.refreshUpstream)
	}
	return h
}

// SetPublicIP updates the IPv4 address spoofed for ActionProxy A queries.
func (h *Handler) SetPublicIP(ip string) {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	var clean string
	if parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			clean = v4.String()
		}
	}
	h.mu.Lock()
	h.publicIP = clean
	h.mu.Unlock()
}

func (h *Handler) getPublicIP() string {
	h.mu.RLock()
	ip := h.publicIP
	h.mu.RUnlock()
	return ip
}

// SetRateLimitQPS updates the runtime rate limiter safely.
func (h *Handler) SetRateLimitQPS(qps int) {
	h.mu.Lock()
	h.limiter = NewRateLimiter(qps)
	h.mu.Unlock()
}

// RateLimitedCount returns the total number of rate-limited queries.
func (h *Handler) RateLimitedCount() uint64 {
	return h.limited.Load()
}

// ServeDNS implements dns.Handler for UDP/TCP.
func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	proto := "UDP"
	if w.RemoteAddr() != nil && strings.Contains(w.RemoteAddr().Network(), "tcp") {
		proto = "TCP"
	}
	h.serve(w, r, proto)
}

// ServeWithProto returns a dns.HandlerFunc tagged with a fixed protocol name (e.g. "DoT").
func (h *Handler) ServeWithProto(proto string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		h.serve(w, r, proto)
	}
}

func (h *Handler) serve(w dns.ResponseWriter, r *dns.Msg, proto string) {
	peerIP := ""
	if w.RemoteAddr() != nil {
		peerIP = netutil.NormalizeAddr(w.RemoteAddr().String())
	}
	resp := h.ProcessQuery(r, peerIP, proto, peerIP)
	if resp == nil {
		return
	}
	if proto == "TCP" || proto == "DoT" {
		attachTCPKeepalive(resp, r, proto)
	}
	if proto == "UDP" {
		resp.Truncate(udpSize(r))
	}
	_ = w.WriteMsg(resp)
}

// ProcessQuery executes the full PowerGamesDNS resolution pipeline.
func (h *Handler) ProcessQuery(r *dns.Msg, clientIP, proto, peerIP string) *dns.Msg {
	start := time.Now()
	if r == nil {
		return nil
	}
	h.totalQueries.Add(1)
	if h.telemetry != nil {
		h.telemetry.RecordQuery()
	}

	h.mu.RLock()
	limiter := h.limiter
	h.mu.RUnlock()

	if !limiter.allow(clientIP, peerIP) {
		cnt := h.limited.Add(1)
		if cnt%rateLimitLogSample == 1 {
			log.Printf("[DNS] rate limit exceeded from=%s proto=%s total_limited=%d", clientIP, proto, cnt)
		}
		if proto == "UDP" {
			return nil
		}
		return errorReply(r, dns.RcodeRefused)
	}

	if len(r.Question) != 1 {
		return errorReply(r, dns.RcodeFormatError)
	}
	if r.Opcode != dns.OpcodeQuery {
		return errorReply(r, dns.RcodeNotImplemented)
	}

	q := r.Question[0]
	domain := strings.TrimSuffix(strings.ToLower(q.Name), ".")

	var activeClient *database.Client
	accountName := "Public"
	if h.access != nil {
		allowed, client := h.access.IsIPAllowed(clientIP)
		if !allowed && !h.access.IsAllowAll() {
			m := errorReply(r, dns.RcodeRefused)
			attachProhibitedEDE(m, r)
			h.logQuery(clientIP, "Unauthorized", proto, domain, "ACL Refused", "REFUSED", start, false, false)
			return m
		}
		if client != nil {
			activeClient = client
			accountName = client.Name
		}
	}

	if activeClient != nil && h.quota != nil && h.quota.QuotaExceeded(activeClient) {
		m := errorReply(r, dns.RcodeRefused)
		attachProhibitedEDE(m, r)
		h.logQuery(clientIP, accountName, proto, domain, "Quota Exceeded", "QUOTA", start, false, false)
		return m
	}

	if q.Qtype == dns.TypeANY {
		m := errorReply(r, dns.RcodeRefused)
		h.logQuery(clientIP, accountName, proto, domain, "RFC 8482 ANY Refused", "BLOCK", start, false, false)
		return m
	}

	// 1. Per-client personal custom DNS override
	if activeClient != nil && len(activeClient.CustomRecords) > 0 {
		if recIP, ok := matcher.LookupClientCustomRecord(activeClient.CustomRecords, domain); ok {
			resp := customRecordReply(r, q, recIP)
			h.logQuery(clientIP, accountName, proto, domain, matcher.RuleClientCustomRec, "CUSTOM", start, false, false)
			return resp
		}
	}

	// 2. Global custom DNS override
	if h.matcher != nil {
		if recIP, ok := h.matcher.GetCustomRecord(domain); ok {
			resp := customRecordReply(r, q, recIP)
			h.logQuery(clientIP, accountName, proto, domain, matcher.RuleCustomRecord, "CUSTOM", start, false, false)
			return resp
		}
	}

	// 3. Policy evaluation
	action := matcher.ActionDirect
	rule := "Direct"
	if h.matcher != nil {
		if activeClient != nil {
			action, rule = h.matcher.MatchClient(domain, matcher.ClientPolicy{
				PolicyMode:      activeClient.PolicyMode,
				AllowPolicies:   activeClient.CustomPolicies,
				PolicyOverrides: activeClient.PolicyOverrides,
				CustomProxied:   activeClient.CustomProxied,
				CustomDirect:    activeClient.CustomDirect,
				CustomBlocked:   activeClient.CustomBlocked,
			})
		} else {
			action, rule = h.matcher.Match(domain)
		}
	}

	switch action {
	case matcher.ActionBlock:
		m := emptySuccessReply(r)
		if q.Qtype == dns.TypeA {
			if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A 0.0.0.0", q.Name)); err == nil {
				m.Answer = append(m.Answer, rr)
			}
		} else if q.Qtype == dns.TypeAAAA {
			if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN AAAA ::", q.Name)); err == nil {
				m.Answer = append(m.Answer, rr)
			}
		}
		h.logQuery(clientIP, accountName, proto, domain, rule, "BLOCK", start, false, false)
		return m

	case matcher.ActionProxy:
		pubIP := h.getPublicIP()
		if q.Qtype == dns.TypeA && pubIP != "" {
			rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, pubIP))
			if err != nil {
				m := errorReply(r, dns.RcodeServerFailure)
				h.logQuery(clientIP, accountName, proto, domain, rule, "PROXY_FAILED", start, false, false)
				return m
			}
			m := emptySuccessReply(r)
			m.Answer = append(m.Answer, rr)
			h.logQuery(clientIP, accountName, proto, domain, rule, "PROXY", start, false, false)
			return m
		}
		if q.Qtype == dns.TypeAAAA && pubIP != "" {
			m := emptySuccessReply(r)
			h.logQuery(clientIP, accountName, proto, domain, rule, "PROXY_IPV6_SINK", start, false, false)
			return m
		}
	}

	// 4. Direct path: Cache lookup
	normQ := dns.Question{
		Name:   strings.ToLower(q.Name),
		Qtype:  q.Qtype,
		Qclass: q.Qclass,
	}
	if h.cache != nil {
		if cached, stale := h.cache.Lookup(normQ); cached != nil {
			cached.Id = r.Id
			cached.Question = r.Question
			cached.RecursionDesired = r.RecursionDesired
			act := "CACHED"
			if stale {
				act = "STALE"
			}
			h.logQuery(clientIP, accountName, proto, domain, rule, act, start, true, false)
			return cached
		}
	}

	// 5. Direct path: Upstream racing / hedging
	if h.upstreams == nil {
		return errorReply(r, dns.RcodeServerFailure)
	}
	resp, err := h.upstreams.Exchange(r)
	if err != nil || resp == nil {
		m := errorReply(r, dns.RcodeServerFailure)
		h.logQuery(clientIP, accountName, proto, domain, rule, "SERVFAIL", start, false, true)
		return m
	}

	if h.cache != nil && !resp.Truncated && (resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
		h.cache.Put(normQ, resp)
		h.cache.ClampTTLs(resp)
	}
	if proto != "UDP" && resp.Truncated {
		log.Printf("[DNS] upstream truncated response on stream proto=%s domain=%s", proto, domain)
		m := errorReply(r, dns.RcodeServerFailure)
		h.logQuery(clientIP, accountName, proto, domain, rule, "SERVFAIL", start, false, true)
		return m
	}

	resp.Id = r.Id
	h.logQuery(clientIP, accountName, proto, domain, rule, "DIRECT", start, false, true)
	return resp
}

func (h *Handler) refreshUpstream(q dns.Question) (*dns.Msg, error) {
	if h.upstreams == nil {
		return nil, fmt.Errorf("no upstream pool")
	}
	req := new(dns.Msg)
	req.SetQuestion(q.Name, q.Qtype)
	req.Question[0].Qclass = q.Qclass
	req.RecursionDesired = true
	return h.upstreams.Exchange(req)
}

func (h *Handler) logQuery(clientIP, account, proto, domain, rule, action string, start time.Time, cached, uncached bool) {
	if h.telemetry == nil {
		return
	}
	ms := float64(time.Since(start).Microseconds()) / 1000.0
	h.telemetry.RecordLatency(ms, uncached)
	h.telemetry.LogQuery(database.QueryLogItem{
		Timestamp:   time.Now(),
		ClientIP:    clientIP,
		AccountName: account,
		Protocol:    proto,
		Domain:      domain,
		RuleMatched: rule,
		Action:      action,
		LatencyMs:   ms,
		Cached:      cached,
	})
}

func errorReply(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	m.RecursionAvailable = true
	return m
}

func emptySuccessReply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	return m
}

func customRecordReply(r *dns.Msg, q dns.Question, rawIP string) *dns.Msg {
	m := emptySuccessReply(r)
	parsed := net.ParseIP(strings.TrimSpace(rawIP))
	if parsed == nil {
		return m
	}
	if q.Qtype == dns.TypeA && parsed.To4() != nil {
		if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN A %s", q.Name, parsed.To4().String())); err == nil {
			m.Answer = append(m.Answer, rr)
		}
	} else if q.Qtype == dns.TypeAAAA && parsed.To4() == nil {
		if rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN AAAA %s", q.Name, parsed.String())); err == nil {
			m.Answer = append(m.Answer, rr)
		}
	}
	return m
}

func attachProhibitedEDE(resp, req *dns.Msg) {
	if req.IsEdns0() == nil {
		return
	}
	opt := resp.IsEdns0()
	if opt == nil {
		resp.SetEdns0(1232, false)
		opt = resp.IsEdns0()
	}
	opt.Option = append(opt.Option, &dns.EDNS0_EDE{
		InfoCode:  dns.ExtendedErrorCodeProhibited,
		ExtraText: "Client IP is not authorized on this PowerGamesDNS server.",
	})
}

func attachTCPKeepalive(resp, req *dns.Msg, proto string) {
	reqOpt := req.IsEdns0()
	if reqOpt == nil {
		return
	}
	wantsKeepalive := false
	for _, o := range reqOpt.Option {
		if _, ok := o.(*dns.EDNS0_TCP_KEEPALIVE); ok {
			wantsKeepalive = true
			break
		}
	}
	if !wantsKeepalive {
		return
	}
	units := uint16(keepaliveTCPUnits)
	if proto == "DoT" {
		units = keepaliveDoTUnits
	}
	respOpt := resp.IsEdns0()
	if respOpt == nil {
		resp.SetEdns0(1232, false)
		respOpt = resp.IsEdns0()
	}
	for i, existing := range respOpt.Option {
		if _, ok := existing.(*dns.EDNS0_TCP_KEEPALIVE); ok {
			respOpt.Option[i] = &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: units}
			return
		}
	}
	respOpt.Option = append(respOpt.Option, &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE, Timeout: units})
}

func udpSize(r *dns.Msg) int {
	size := dns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		if int(opt.UDPSize()) > size {
			size = int(opt.UDPSize())
		}
	}
	if size > 4096 {
		size = 4096
	}
	return size
}
