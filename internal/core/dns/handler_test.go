package dns

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/miekg/dns"

	"github.com/ImNixar/PowerGamesDNS/internal/core/cache"
	"github.com/ImNixar/PowerGamesDNS/internal/core/matcher"
	"github.com/ImNixar/PowerGamesDNS/internal/database"
)

type stubAccess struct {
	allowAll bool
	clients  map[string]*database.Client
}

func (s *stubAccess) IsIPAllowed(ip string) (bool, *database.Client) {
	if c, ok := s.clients[ip]; ok {
		return true, c
	}
	return s.allowAll, nil
}
func (s *stubAccess) IsAllowAll() bool { return s.allowAll }

func TestHandlerACLRFC8914ProxyAndClientCustomRecord(t *testing.T) {
	m := matcher.NewMatcher()
	c := cache.NewCache(100, 60, 3600)
	defer c.Close()

	acc := &stubAccess{
		allowAll: false,
		clients: map[string]*database.Client{
			"198.51.100.10": {
				ID:            "c1",
				Name:          "Player1",
				Enabled:       true,
				CustomRecords: map[string]string{"my.game.lan": "10.10.10.5"},
			},
		},
	}

	h := NewHandler("203.0.113.50", m, c, nil, acc, nil, nil, 200)

	// 1. Unauthorized IP receives REFUSED + EDE 18 Prohibited
	req := new(dns.Msg)
	req.SetQuestion("playvalorant.com.", dns.TypeA)
	req.SetEdns0(1232, false)
	resp := h.ProcessQuery(req, "203.0.113.99", "UDP", "203.0.113.99")
	if resp == nil || resp.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED, got %v", resp)
	}
	opt := resp.IsEdns0()
	if opt == nil || len(opt.Option) == 0 {
		t.Fatal("expected EDNS0 EDE Prohibited option")
	}

	// 2. Authorized IP gets spoofed publicIP for proxied A record
	resp = h.ProcessQuery(req, "198.51.100.10", "UDP", "198.51.100.10")
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected proxied A answer, got %v", resp)
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "203.0.113.50" {
		t.Fatalf("expected 203.0.113.50, got %v", resp.Answer[0])
	}

	// 3. AAAA on proxied domain returns empty NOERROR (IPv6 leak prevention)
	req6 := new(dns.Msg)
	req6.SetQuestion("playvalorant.com.", dns.TypeAAAA)
	resp6 := h.ProcessQuery(req6, "198.51.100.10", "UDP", "198.51.100.10")
	if resp6 == nil || resp6.Rcode != dns.RcodeSuccess || len(resp6.Answer) != 0 {
		t.Fatalf("expected empty NOERROR for proxied AAAA, got %v", resp6)
	}

	// 4. Per-client custom record override
	reqCustom := new(dns.Msg)
	reqCustom.SetQuestion("my.game.lan.", dns.TypeA)
	respCustom := h.ProcessQuery(reqCustom, "198.51.100.10", "UDP", "198.51.100.10")
	if respCustom == nil || len(respCustom.Answer) != 1 {
		t.Fatalf("expected client custom record answer, got %v", respCustom)
	}

	// 5. DoH handler token gate
	doh := NewDoHHandler(h)
	doh.SetTokens([]string{"secret-doh"})
	rec := httptest.NewRecorder()
	doh.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dns-query", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without DoH token, got %d", rec.Code)
	}

	// 6. Per-user custom smart policy: User VIP has downloads enabled while default Player1 does not.
	acc.clients["198.51.100.11"] = &database.Client{
		ID:              "c2",
		Name:            "VIP",
		Enabled:         true,
		PolicyMode:      "inherit",
		PolicyOverrides: map[string]bool{"enable_downloads": true},
		CustomBlocked:   []string{"blockme.example"},
	}
	reqDL := new(dns.Msg)
	reqDL.SetQuestion("lancache.steamcontent.com.", dns.TypeA)
	respVIP := h.ProcessQuery(reqDL, "198.51.100.11", "UDP", "198.51.100.11")
	if respVIP == nil || respVIP.Rcode != dns.RcodeSuccess || len(respVIP.Answer) != 1 {
		t.Fatalf("expected VIP downloads query to be proxied, got %v", respVIP)
	}
	if a, ok := respVIP.Answer[0].(*dns.A); !ok || a.A.String() != "203.0.113.50" {
		t.Fatalf("expected VIP downloads -> 203.0.113.50, got %v", respVIP.Answer[0])
	}
	// Default Player1 stays direct (falls past proxy -> SERVFAIL because stub has nil upstreams).
	respDef := h.ProcessQuery(reqDL, "198.51.100.10", "UDP", "198.51.100.10")
	if respDef == nil || respDef.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected default client downloads to NOT proxy (direct path with nil upstream = SERVFAIL), got %v", respDef)
	}
	// Per-user custom block overrides cleanly for VIP only.
	reqBlk := new(dns.Msg)
	reqBlk.SetQuestion("blockme.example.", dns.TypeA)
	respBlk := h.ProcessQuery(reqBlk, "198.51.100.11", "UDP", "198.51.100.11")
	if respBlk == nil || len(respBlk.Answer) != 1 || respBlk.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected per-user custom block 0.0.0.0, got %v", respBlk)
	}
}
