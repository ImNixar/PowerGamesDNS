package matcher

// forcedDirectGroups prevents UDP real-time media and non-HTTP/TLS binary ports from hitting the TCP SNI proxy.
var forcedDirectGroups = map[string][]string{
	RuleRealtimeDirect: {
		"discord.media", "*.discord.media",
		"vivox.com", "*.vivox.com",
		"stun.l.google.com", "stun1.l.google.com", "stun2.l.google.com",
	},
	RuleUnproxyableDirect: {
		"cm.steampowered.com",
		"dl.google.com", "*.dl.google.com",
		"gvt1.com", "*.gvt1.com",
		"gvt2.com", "*.gvt2.com",
	},
}

func isForcedDirect(rule string) bool {
	return rule == RuleRealtimeDirect || rule == RuleUnproxyableDirect
}
