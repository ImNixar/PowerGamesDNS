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

func TestPresetDomainsAndEvaluateDetailed(t *testing.T) {
	m := NewMatcher()
	name, doms, act, ok := PresetDomains("enable_riot")
	if !ok || name != "Riot Games & Valorant" || act != "PROXY" || len(doms) < 4 {
		t.Fatalf("unexpected PresetDomains: name=%q act=%q ok=%v len=%d", name, act, ok, len(doms))
	}
	if _, _, _, bad := PresetDomains("nonexistent_key"); bad {
		t.Fatal("expected unknown preset key to return ok=false")
	}

	ev := m.EvaluateDetailed("https://auth.riotgames.com/login", nil, nil)
	if ev.Domain != "auth.riotgames.com" || ev.Action != "PROXY" || ev.MatchedRule != "Riot Games & Valorant" || ev.MatchedPattern != "*.riotgames.com" {
		t.Fatalf("unexpected EvaluateDetailed result: %+v", ev)
	}

	// Disable AdBlock (off by default) and verify MatchingPresets still reveals the match.
	adEv := m.EvaluateDetailed("ads.doubleclick.net", nil, nil)
	if adEv.Action != "DIRECT" || len(adEv.MatchingPresets) == 0 || adEv.MatchingPresets[0].Enabled {
		t.Fatalf("expected DIRECT + disabled MatchingPreset for doubleclick, got %+v", adEv)
	}

	// Client custom record takes top precedence.
	recEv := m.EvaluateDetailed("playvalorant.com", nil, map[string]string{"playvalorant.com": "10.9.8.7"})
	if recEv.Action != "CUSTOM_RECORD" || recEv.CustomRecordIP != "10.9.8.7" {
		t.Fatalf("expected CUSTOM_RECORD override, got %+v", recEv)
	}

	// Per-user downloads override: User A can download, User B stays DIRECT, User A can disable Riot while inheriting others.
	vipDownloads := ClientPolicy{
		PolicyMode:      "inherit",
		PolicyOverrides: map[string]bool{"enable_downloads": true, "enable_riot": false},
		CustomProxied:   []string{"*.private-vpn.example"},
		CustomDirect:    []string{"direct-only.epicgames.com"},
		CustomBlocked:   []string{"ads.gaming.test"},
	}
	if a, r := m.MatchClient("lancache.steamcontent.com", vipDownloads); a != ActionProxy || r != RuleDownloads {
		t.Fatalf("expected VIP downloads override -> PROXY, got %v (%s)", a, r)
	}
	if a, r := m.MatchClient("lancache.steamcontent.com", ClientPolicy{}); a != ActionDirect || r != RuleDownloads {
		t.Fatalf("expected default user downloads -> DIRECT, got %v (%s)", a, r)
	}
	if a, _ := m.MatchClient("playvalorant.com", vipDownloads); a != ActionDirect {
		t.Fatalf("expected per-user Riot disabled -> DIRECT, got %v", a)
	}
	if a, r := m.MatchClient("login.private-vpn.example", vipDownloads); a != ActionProxy || r != RuleClientCustomProxy {
		t.Fatalf("expected per-client custom proxy, got %v (%s)", a, r)
	}
	if a, r := m.MatchClient("direct-only.epicgames.com", vipDownloads); a != ActionDirect || r != RuleClientCustomDir {
		t.Fatalf("expected per-client custom direct, got %v (%s)", a, r)
	}
	if a, r := m.MatchClient("ads.gaming.test", vipDownloads); a != ActionBlock || r != RuleClientCustomBlock {
		t.Fatalf("expected per-client custom block, got %v (%s)", a, r)
	}
}
