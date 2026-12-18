package upstream

import "testing"

func TestParseMultiProtocolUpstreams(t *testing.T) {
	list := normalizeUpstreams([]string{
		"1.1.1.1",
		"tcp://8.8.8.8:53",
		"tls://1.1.1.1:853",
		"https://dns.google/dns-query",
		"invalid host!",
	})
	if len(list) != 4 {
		t.Fatalf("expected 4 valid upstreams, got %d", len(list))
	}
	if list[0].proto != protoUDP || list[1].proto != protoTCP || list[2].proto != protoDoT || list[3].proto != protoDoH {
		t.Fatalf("unexpected protocols parsed: %+v", list)
	}
	for _, bad := range []string{"not-valid", "1.2.3.999", "0.0.0.0:53", "udp://[::1", "https://not-valid/dns-query"} {
		if norm, ok := ValidateUpstream(bad); ok {
			t.Fatalf("expected invalid upstream %q to be rejected, got %q", bad, norm)
		}
	}
	for _, good := range []string{"[2001:4860:4860::8888]:53", "2001:4860:4860::8844", "tls://dns.quad9.net:853", "https://dns.google/dns-query"} {
		if _, ok := ValidateUpstream(good); !ok {
			t.Fatalf("expected valid upstream %q to pass", good)
		}
	}
}
