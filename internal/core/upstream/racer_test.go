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
}
