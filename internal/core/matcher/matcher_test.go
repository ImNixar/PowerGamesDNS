package matcher

import "testing"

func TestMatcherPrecedenceAndDownloadsVeto(t *testing.T) {
	m := NewMatcher()

	act, rule := m.Match("playvalorant.com")
	if act != ActionProxy || rule != "Riot Games & Valorant" {
		t.Fatalf("expected PROXY Riot, got %v (%s)", act, rule)
	}

	// Downloads stay direct by default even though Steam is enabled.
	act, rule = m.Match("lancache.steamcontent.com")
	if act != ActionDirect || rule != RuleDownloads {
		t.Fatalf("expected DIRECT downloads veto, got %v (%s)", act, rule)
	}

	// Forced direct realtime voice stays direct.
	act, rule = m.Match("us-east.discord.media")
	if act != ActionDirect || rule != RuleRealtimeDirect {
		t.Fatalf("expected DIRECT realtime media, got %v (%s)", act, rule)
	}

	// Custom proxy overrides downloads veto & realtime.
	m.SetCustomRules([]string{"lancache.steamcontent.com"}, []string{"ads.example.com"}, []string{"playvalorant.com"}, map[string]string{"lan.box": "192.168.1.50"})
	act, rule = m.Match("playvalorant.com")
	if act != ActionDirect || rule != RuleCustomDirect {
		t.Fatalf("expected custom direct override, got %v (%s)", act, rule)
	}
	act, rule = m.Match("ads.example.com")
	if act != ActionBlock || rule != RuleCustomBlock {
		t.Fatalf("expected custom block, got %v (%s)", act, rule)
	}
	act, rule = m.Match("lancache.steamcontent.com")
	if act != ActionProxy || rule != RuleCustomProxy {
		t.Fatalf("expected custom proxy override, got %v (%s)", act, rule)
	}
	if ip, ok := m.GetCustomRecord("lan.box"); !ok || ip != "192.168.1.50" {
		t.Fatalf("expected custom record 192.168.1.50, got %q (%v)", ip, ok)
	}
}
