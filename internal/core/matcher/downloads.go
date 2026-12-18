package matcher

// PresetDownloads holds bulk multi-gigabyte CDN depot domains kept direct by default
// so VPS egress bandwidth and subscriber quotas are not exhausted by game patches.
var PresetDownloads = []string{
	// Steam depots
	"steamcontent.com", "*.steamcontent.com",
	"lancache.steamcontent.com",
	// Epic Games depots
	"download.epicgames.com", "download2.epicgames.com", "download3.epicgames.com", "download4.epicgames.com",
	"epicgames-download1.akamaized.net", "fastly-download.epicgames.com",
	// Xbox / Microsoft Store
	"dlassets.xboxlive.com", "dlassets2.xboxlive.com",
	"assets1.xboxlive.com", "assets2.xboxlive.com",
	"xvcf1.xboxlive.com", "xvcf2.xboxlive.com",
	// PlayStation CDN
	"gs2.ww.prod.dl.playstation.net", "gst.prod.dl.playstation.net", "dl.playstation.net", "*.dl.playstation.net",
	// Blizzard / Battle.net
	"blzddist1-a.akamaihd.net", "cdn.blizzard.com", "level3.blizzard.com", "edge.blizzard.com", "dist.blizzard.com", "llnw.blizzard.com",
	// Riot CDN
	"riotgamespatcher-a.akamaihd.net", "dyn.riotcdn.net", "lol.dyn.riotcdn.net", "valorant.dyn.riotcdn.net",
	// EA
	"origin-a.akamaihd.net", "lvlt.cdn.ea.com",
	// Ubisoft
	"cdn.ubi.com", "ubisoftconnect.cdn.ubi.com",
	// Rockstar
	"patches.rockstargames.com",
	// Roblox
	"setup.rbxcdn.com", "setup-ak.rbxcdn.com",
	// GOG
	"cdn.gog.com", "gog-cdn-fastly.gog.com",
}
