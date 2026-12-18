package proxy

import (
	"net/netip"
	"testing"
)

func TestExtractHTTPHostStrict(t *testing.T) {
	okReq := []byte("GET / HTTP/1.1\r\nHost: playvalorant.com:443\r\n\r\n")
	h, err := ExtractHTTPHost(okReq)
	if err != nil || h != "playvalorant.com" {
		t.Fatalf("expected playvalorant.com, got %q err=%v", h, err)
	}

	smuggled := []byte("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")
	if _, err := ExtractHTTPHost(smuggled); err != ErrHostAmbiguous {
		t.Fatalf("expected ErrHostAmbiguous, got %v", err)
	}

	folded := []byte("GET / HTTP/1.1\r\nHost: a.com\r\n folded: 1\r\n\r\n")
	if _, err := ExtractHTTPHost(folded); err != ErrHostAmbiguous {
		t.Fatalf("expected ErrHostAmbiguous for folded line, got %v", err)
	}
}

func TestTargetGuardBlocksPrivateAndObfuscated(t *testing.T) {
	badHosts := []string{
		"localhost",
		"api.internal",
		"2130706433",
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.5",
	}
	for _, h := range badHosts {
		if _, err := NormalizeHostname(h); err == nil {
			t.Fatalf("expected %q to be blocked", h)
		}
	}
	if !IsBlockedAddr(netip.MustParseAddr("::ffff:127.0.0.1")) {
		t.Fatal("expected IPv4-mapped loopback to be blocked")
	}
	if IsBlockedAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("1.1.1.1 should be allowed")
	}
}
