package matcher

import "strings"

// PresetRuleKeys maps config/API enable_* keys to human-readable preset display names.
var PresetRuleKeys = map[string]string{
	"enable_riot":            "Riot Games & Valorant",
	"enable_epic":            "Epic Games & Fortnite",
	"enable_steam":           "Steam & Valve",
	"enable_pubg":            "PUBG & Krafton",
	"enable_call_of_duty":    "Call of Duty & Activision",
	"enable_supercell":       "Supercell (Clash / Brawl)",
	"enable_discord":         "Discord & Voice",
	"enable_ea":              "EA Sports & Origin",
	"enable_blizzard":        "Blizzard & Battle.net",
	"enable_ubisoft":         "Ubisoft Connect",
	"enable_rockstar":        "Rockstar Games & GTA",
	"enable_xbox":            "Xbox Live & Game Pass",
	"enable_playstation":     "PlayStation Network",
	"enable_nintendo":        "Nintendo Switch Online",
	"enable_roblox":          "Roblox",
	"enable_shooters_extra":  "Tactical Shooters Extra",
	"enable_anime_gacha":     "Anime, Gacha & MMORPG",
	"enable_sports_racing":   "Sports, Fighting & Racing",
	"enable_coop_survival":   "Co-op & Survival",
	"enable_platforms_extra": "Anti-Cheat & Cloud Gaming",
	"enable_spotify":         "Spotify",
	"enable_soundcloud":      "SoundCloud",
	"enable_twitch":          "Twitch",
	"enable_kick":            "Kick",
	"enable_google":          "Google & YouTube",
	"enable_ai":              "AI Platforms (OpenAI / Claude)",
	"enable_social":          "Social & Messaging",
	"enable_dev403":          "Developer 403 Bypass",
	"enable_adblock":         "AdBlock & Tracker Sinkhole",
	"enable_familysafe":      "FamilySafe Protection",
	"enable_downloads":       RuleDownloads,
}

var defaultOffPresets = map[string]bool{
	RuleDownloads:                true,
	"AdBlock & Tracker Sinkhole": true,
	"FamilySafe Protection":      true,
}

var blockPresets = map[string]bool{
	"AdBlock & Tracker Sinkhole": true,
	"FamilySafe Protection":      true,
}

func isBlockPreset(name string) bool {
	return blockPresets[name]
}

var policyCatalogOrder = []PolicyMeta{
	{Key: "enable_riot", Name: "Riot Games & Valorant", Category: "Gaming", Description: "Valorant, League of Legends, TFT, Riot Client & Vanguard", DefaultOn: true},
	{Key: "enable_epic", Name: "Epic Games & Fortnite", Category: "Gaming", Description: "Fortnite, Epic Launcher, Rocket League & Fall Guys", DefaultOn: true},
	{Key: "enable_steam", Name: "Steam & Valve", Category: "Gaming", Description: "Steam Store, Community, CS2, Dota 2 & Matchmaking", DefaultOn: true},
	{Key: "enable_pubg", Name: "PUBG & Krafton", Category: "Gaming", Description: "PUBG PC, PUBG Mobile & Krafton services", DefaultOn: true},
	{Key: "enable_call_of_duty", Name: "Call of Duty & Activision", Category: "Gaming", Description: "Warzone, MW/BO6, Call of Duty Mobile & Demonware", DefaultOn: true},
	{Key: "enable_supercell", Name: "Supercell (Clash / Brawl)", Category: "Gaming", Description: "Clash of Clans, Clash Royale & Brawl Stars", DefaultOn: true},
	{Key: "enable_ea", Name: "EA Sports & Origin", Category: "Gaming", Description: "EA App, FC 25, Apex Legends & Battlefield", DefaultOn: true},
	{Key: "enable_blizzard", Name: "Blizzard & Battle.net", Category: "Gaming", Description: "Overwatch 2, World of Warcraft, Diablo IV & Hearthstone", DefaultOn: true},
	{Key: "enable_ubisoft", Name: "Ubisoft Connect", Category: "Gaming", Description: "Rainbow Six Siege, Assassin's Creed & Ubisoft Connect", DefaultOn: true},
	{Key: "enable_rockstar", Name: "Rockstar Games & GTA", Category: "Gaming", Description: "GTA Online, Red Dead Online & Social Club", DefaultOn: true},
	{Key: "enable_xbox", Name: "Xbox Live & Game Pass", Category: "Consoles", Description: "Xbox Series X/S auth, Live, Game Pass & Cloud Gaming", DefaultOn: true},
	{Key: "enable_playstation", Name: "PlayStation Network", Category: "Consoles", Description: "PS4/PS5 PSN auth, Store & Party services", DefaultOn: true},
	{Key: "enable_nintendo", Name: "Nintendo Switch Online", Category: "Consoles", Description: "Nintendo eShop, Account & Switch Online matchmaking", DefaultOn: true},
	{Key: "enable_roblox", Name: "Roblox", Category: "Gaming", Description: "Roblox web, client auth & game join APIs", DefaultOn: true},
	{Key: "enable_shooters_extra", Name: "Tactical Shooters Extra", Category: "Gaming", Description: "Escape from Tarkov, The Finals, Delta Force, Helldivers 2 & Hunt", DefaultOn: true},
	{Key: "enable_anime_gacha", Name: "Anime, Gacha & MMORPG", Category: "Gaming", Description: "Genshin Impact, Honkai: Star Rail, ZZZ, Wuthering Waves, PoE & Warframe", DefaultOn: true},
	{Key: "enable_sports_racing", Name: "Sports, Fighting & Racing", Category: "Gaming", Description: "eFootball, Tekken 8, Street Fighter 6, Forza & F1", DefaultOn: true},
	{Key: "enable_coop_survival", Name: "Co-op & Survival", Category: "Gaming", Description: "Rust, DayZ, Dead by Daylight, Minecraft & Terraria", DefaultOn: true},
	{Key: "enable_platforms_extra", Name: "Anti-Cheat & Cloud Gaming", Category: "Platforms", Description: "FACEIT AC, EAC, BattlEye, GeForce NOW, Boosteroid, Razer & Logitech", DefaultOn: true},
	{Key: "enable_discord", Name: "Discord & Voice", Category: "Communication", Description: "Discord App, Gateway & Anti-Filter Relay (UDP voice stays direct)", DefaultOn: true},
	{Key: "enable_spotify", Name: "Spotify", Category: "Media", Description: "Spotify login, playlists & audio streaming", DefaultOn: true},
	{Key: "enable_soundcloud", Name: "SoundCloud", Category: "Media", Description: "SoundCloud web, API & streams", DefaultOn: true},
	{Key: "enable_twitch", Name: "Twitch", Category: "Media", Description: "Twitch streams, chat & Drops", DefaultOn: true},
	{Key: "enable_kick", Name: "Kick", Category: "Media", Description: "Kick streaming & chat", DefaultOn: true},
	{Key: "enable_google", Name: "Google & YouTube", Category: "Web & AI", Description: "Google Search, Gmail, Drive, YouTube (update CDNs forced direct)", DefaultOn: true},
	{Key: "enable_ai", Name: "AI Platforms (OpenAI / Claude)", Category: "Web & AI", Description: "OpenAI, ChatGPT, Anthropic Claude, Gemini, Perplexity, Cursor & HuggingFace", DefaultOn: true},
	{Key: "enable_social", Name: "Social & Messaging", Category: "Communication", Description: "X/Twitter, Instagram, Facebook, Telegram web & Reddit", DefaultOn: true},
	{Key: "enable_dev403", Name: "Developer 403 Bypass", Category: "Developer", Description: "Docker Hub, NPM, PyPI, Gradle, Android Dev, GitHub Copilot & Go Proxy", DefaultOn: true},
	{Key: "enable_adblock", Name: "AdBlock & Tracker Sinkhole", Category: "Filtering", Description: "Blocks telemetry, ad networks & analytics trackers", DefaultOn: false},
	{Key: "enable_familysafe", Name: "FamilySafe Protection", Category: "Filtering", Description: "Blocks adult & explicit domains at DNS level", DefaultOn: false},
	{Key: "enable_downloads", Name: RuleDownloads, Category: "Bandwidth Policy", Description: "Proxy multi-GB game depots (OFF by default to save VPS bandwidth)", DefaultOn: false},
}

// PolicyCatalog returns ordered policy metadata with live domain counts and preset actions.
func PolicyCatalog() []PolicyMeta {
	presets := GetAllPresets()
	out := make([]PolicyMeta, len(policyCatalogOrder))
	for i, p := range policyCatalogOrder {
		p.DomainCount = len(presets[p.Name])
		p.Action = PresetAction(p.Name)
		out[i] = p
	}
	return out
}

// PresetAction returns the routing effect of a named preset ("PROXY", "BLOCK", or "BANDWIDTH_VETO").
func PresetAction(name string) string {
	if isBlockPreset(name) {
		return "BLOCK"
	}
	if name == RuleDownloads {
		return "BANDWIDTH_VETO"
	}
	return "PROXY"
}

// PresetDomains returns a copy of the domains/patterns belonging to a preset key or display name.
func PresetDomains(keyOrName string) (name string, domains []string, action string, ok bool) {
	name = keyOrName
	if resolved, exists := PresetRuleKeys[keyOrName]; exists {
		name = resolved
	}
	presets := GetAllPresets()
	list, exists := presets[name]
	if !exists {
		return "", nil, "", false
	}
	cp := make([]string, len(list))
	copy(cp, list)
	return name, cp, PresetAction(name), true
}

// PresetExclusions returns built-in forced-direct or safety exceptions relevant to a preset category.
func PresetExclusions(name string) []string {
	switch name {
	case "Discord & Voice":
		return []string{"discord.media (forced direct UDP voice)", "*.discord.media (forced direct UDP voice)"}
	case "Steam & Valve":
		return []string{"cm.steampowered.com (binary socket stays direct)", "*.steamcontent.com (CDN veto unless Downloads ON)"}
	case "Google & YouTube":
		return []string{"dl.google.com / *.dl.google.com (forced direct updates)", "gvt1.com / gvt2.com (forced direct Chrome/Android updates)"}
	case RuleDownloads:
		return []string{"When disabled: matched bulk game patch CDNs stay DIRECT to save bandwidth."}
	default:
		return nil
	}
}

// NormalizePolicyKey resolves either a preset key ("enable_downloads") or display name ("Game & App Downloads").
func NormalizePolicyKey(raw string) (canonicalKey, displayName string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false
	}
	if name, exists := PresetRuleKeys[s]; exists {
		return s, name, true
	}
	for k, name := range PresetRuleKeys {
		if strings.EqualFold(name, s) || strings.EqualFold(k, s) {
			return k, name, true
		}
	}
	return "", "", false
}

// GetAllPresets returns all built-in policy preset domain lists.
func GetAllPresets() map[string][]string {
	return map[string][]string{
		"Riot Games & Valorant": {
			"riotgames.com", "*.riotgames.com", "riotcdn.net", "*.riotcdn.net",
			"playvalorant.com", "*.playvalorant.com", "leagueoflegends.com", "*.leagueoflegends.com",
			"pvp.net", "*.pvp.net", "riot.com", "*.riot.com",
			"lolesports.com", "*.lolesports.com", "teamfighttactics.com", "*.teamfighttactics.com",
		},
		"Epic Games & Fortnite": {
			"epicgames.com", "*.epicgames.com", "epicgames.dev", "*.epicgames.dev",
			"fortnite.com", "*.fortnite.com", "unrealengine.com", "*.unrealengine.com",
			"rocketleague.com", "*.rocketleague.com", "fallguys.com", "*.fallguys.com",
			"ol.epicgames.com", "account-public-service-prod03.ol.epicgames.com",
		},
		"Steam & Valve": {
			"steampowered.com", "*.steampowered.com", "steamcommunity.com", "*.steamcommunity.com",
			"steamstatic.com", "*.steamstatic.com", "steam-api.com", "*.steam-api.com",
			"valvesoftware.com", "*.valvesoftware.com", "counter-strike.net", "*.counter-strike.net",
			"dota2.com", "*.dota2.com", "steamdeck.com", "*.steamdeck.com",
		},
		"PUBG & Krafton": {
			"pubg.com", "*.pubg.com", "krafton.com", "*.krafton.com",
			"pubgmobile.com", "*.pubgmobile.com", "proximabeta.com", "*.proximabeta.com",
			"igamecj.com", "*.igamecj.com", "battlegrounds.pubg.com",
		},
		"Call of Duty & Activision": {
			"callofduty.com", "*.callofduty.com", "activision.com", "*.activision.com",
			"demonware.net", "*.demonware.net", "treyarch.com", "*.treyarch.com",
			"infinityward.com", "*.infinityward.com", "codmobile.com", "*.codmobile.com",
		},
		"Supercell (Clash / Brawl)": {
			"supercell.com", "*.supercell.com", "supercellid.com", "*.supercellid.com",
			"clashofclans.com", "*.clashofclans.com", "clashroyale.com", "*.clashroyale.com",
			"brawlstars.com", "*.brawlstars.com", "game.clashofclans.com", "game.clashroyaleapp.com",
		},
		"Discord & Voice": {
			"discord.com", "*.discord.com", "discordapp.com", "*.discordapp.com",
			"discord.gg", "*.discord.gg", "discordapp.net", "*.discordapp.net",
			"discord.co", "discordstatus.com", "dis.gd",
		},
		"EA Sports & Origin": {
			"ea.com", "*.ea.com", "origin.com", "*.origin.com",
			"tnt-ea.com", "*.tnt-ea.com", "easports.com", "*.easports.com",
			"respawn.com", "*.respawn.com", "bioware.com", "*.bioware.com",
		},
		"Blizzard & Battle.net": {
			"blizzard.com", "*.blizzard.com", "battle.net", "*.battle.net",
			"worldofwarcraft.com", "*.worldofwarcraft.com", "playoverwatch.com", "*.playoverwatch.com",
			"diablo4.blizzard.com", "hearthstone.com", "*.hearthstone.com",
		},
		"Ubisoft Connect": {
			"ubisoft.com", "*.ubisoft.com", "ubi.com", "*.ubi.com",
			"ubisoftconnect.com", "*.ubisoftconnect.com", "rainbow6.com", "*.rainbow6.com",
		},
		"Rockstar Games & GTA": {
			"rockstargames.com", "*.rockstargames.com", "rsg.sc", "*.rsg.sc",
			"socialclub.rockstargames.com", "prod.ros.rockstargames.com",
		},
		"Xbox Live & Game Pass": {
			"xboxlive.com", "*.xboxlive.com", "xbox.com", "*.xbox.com",
			"xboxab.com", "*.xboxab.com", "msgamestudios.com", "*.msgamestudios.com",
			"login.live.com", "account.live.com", "playfabapi.com", "*.playfabapi.com",
		},
		"PlayStation Network": {
			"playstation.com", "*.playstation.com", "playstation.net", "*.playstation.net",
			"sonyentertainmentnetwork.com", "*.sonyentertainmentnetwork.com",
			"sie.sony.com", "psn.com", "*.psn.com",
		},
		"Nintendo Switch Online": {
			"nintendo.com", "*.nintendo.com", "nintendo.net", "*.nintendo.net",
			"nintendowifi.net", "*.nintendowifi.net", "nintendo-europe.com", "*.nintendo-europe.com",
		},
		"Roblox": {
			"roblox.com", "*.roblox.com", "rbxcdn.com", "*.rbxcdn.com",
			"robloxlabs.com", "*.robloxlabs.com",
		},
		"Tactical Shooters Extra": {
			"escapefromtarkov.com", "*.escapefromtarkov.com", "battlestategames.com", "*.battlestategames.com",
			"reachthefinals.com", "*.reachthefinals.com", "embark-studios.com", "*.embark-studios.com",
			"playdeltaforce.com", "*.playdeltaforce.com", "arrowheadgamestudios.com", "*.arrowheadgamestudios.com",
			"huntshowdown.com", "*.huntshowdown.com", "arenabreakoutinfinite.com", "*.arenabreakoutinfinite.com",
		},
		"Anime, Gacha & MMORPG": {
			"hoyoverse.com", "*.hoyoverse.com", "mihoyo.com", "*.mihoyo.com", "hoyolab.com", "*.hoyolab.com",
			"genshin.hoyoverse.com", "hsr.hoyoverse.com", "zenless.hoyoverse.com",
			"kurogames.com", "*.kurogames.com", "wutheringwaves.kurogames.com",
			"pathofexile.com", "*.pathofexile.com", "warframe.com", "*.warframe.com",
			"playlostark.com", "*.playlostark.com", "playthroneandliberty.com", "*.playthroneandliberty.com",
			"finalfantasyxiv.com", "*.finalfantasyxiv.com", "naeu.playblackdesert.com",
		},
		"Sports, Fighting & Racing": {
			"konami.com", "*.konami.com", "efootball.konami.net",
			"streetfighter.com", "*.streetfighter.com", "capcom.com", "*.capcom.com",
			"tekken.com", "*.tekken.com", "bandainamcoent.com", "*.bandainamcoent.com",
			"forzamotorsport.net", "*.forzamotorsport.net", "assettocorsa.gg", "*.assettocorsa.gg",
			"iracing.com", "*.iracing.com", "scssoft.com", "*.scssoft.com",
		},
		"Co-op & Survival": {
			"facepunch.com", "*.facepunch.com", "rust.facepunch.com",
			"bohemia.net", "*.bohemia.net", "dayz.com", "*.dayz.com",
			"deadbydaylight.com", "*.deadbydaylight.com", "bhvr.com", "*.bhvr.com",
			"minecraft.net", "*.minecraft.net", "mojang.com", "*.mojang.com",
			"minecraftservices.com", "*.minecraftservices.com",
		},
		"Anti-Cheat & Cloud Gaming": {
			"faceit.com", "*.faceit.com", "easy.ac", "*.easy.ac", "easyanticheat.net", "*.easyanticheat.net",
			"battleye.com", "*.battleye.com", "geforcenow.com", "*.geforcenow.com", "nvidiagrid.net", "*.nvidiagrid.net",
			"boosteroid.com", "*.boosteroid.com", "razer.com", "*.razer.com", "logitechg.com", "*.logitechg.com",
			"corsair.com", "*.corsair.com", "gog.com", "*.gog.com",
		},
		"Spotify": {
			"spotify.com", "*.spotify.com", "scdn.co", "*.scdn.co", "spotifycdn.com", "*.spotifycdn.com",
		},
		"SoundCloud": {
			"soundcloud.com", "*.soundcloud.com", "sndcdn.com", "*.sndcdn.com",
		},
		"Twitch": {
			"twitch.tv", "*.twitch.tv", "ttvnw.net", "*.ttvnw.net", "jtvnw.net", "*.jtvnw.net",
		},
		"Kick": {
			"kick.com", "*.kick.com", "kick-usercontent.com", "*.kick-usercontent.com",
		},
		"Google & YouTube": {
			"google.com", "*.google.com", "youtube.com", "*.youtube.com", "youtu.be",
			"googlevideo.com", "*.googlevideo.com", "ytimg.com", "*.ytimg.com",
			"gmail.com", "*.gmail.com", "googleapis.com", "*.googleapis.com",
			"gstatic.com", "*.gstatic.com", "googleusercontent.com", "*.googleusercontent.com",
			"gemini.google.com", "aistudio.google.com",
		},
		"AI Platforms (OpenAI / Claude)": {
			"openai.com", "*.openai.com", "chatgpt.com", "*.chatgpt.com", "oaistatic.com", "*.oaistatic.com",
			"anthropic.com", "*.anthropic.com", "claude.ai", "*.claude.ai",
			"perplexity.ai", "*.perplexity.ai", "x.ai", "*.x.ai", "grok.com", "*.grok.com",
			"deepseek.com", "*.deepseek.com", "mistral.ai", "*.mistral.ai",
			"openrouter.ai", "*.openrouter.ai", "huggingface.co", "*.huggingface.co",
			"cursor.sh", "*.cursor.sh", "cursor.com", "*.cursor.com", "kaggle.com", "*.kaggle.com",
		},
		"Social & Messaging": {
			"x.com", "*.x.com", "twitter.com", "*.twitter.com", "twimg.com", "*.twimg.com",
			"instagram.com", "*.instagram.com", "cdninstagram.com", "*.cdninstagram.com",
			"facebook.com", "*.facebook.com", "fbcdn.net", "*.fbcdn.net",
			"reddit.com", "*.reddit.com", "redd.it", "redditstatic.com", "*.redditstatic.com",
			"web.telegram.org", "t.me", "telegram.org", "*.telegram.org",
		},
		"Developer 403 Bypass": {
			"docker.io", "*.docker.io", "docker.com", "*.docker.com", "registry-1.docker.io",
			"npmjs.org", "*.npmjs.org", "npmjs.com", "*.npmjs.com",
			"pypi.org", "*.pypi.org", "pythonhosted.org", "*.pythonhosted.org",
			"gradle.org", "*.gradle.org", "android.com", "*.android.com",
			"proxy.golang.org", "sum.golang.org", "pkg.go.dev",
			"githubcopilot.com", "*.githubcopilot.com", "crates.io", "*.crates.io",
		},
		"AdBlock & Tracker Sinkhole": {
			"doubleclick.net", "*.doubleclick.net", "googlesyndication.com", "*.googlesyndication.com",
			"googleadservices.com", "*.googleadservices.com", "google-analytics.com", "*.google-analytics.com",
			"ads.facebook.com", "pixel.facebook.com", "analytics.twitter.com",
			"app-measurement.com", "*.app-measurement.com", "scorecardresearch.com", "*.scorecardresearch.com",
			"adnxs.com", "*.adnxs.com", "taboola.com", "*.taboola.com", "outbrain.com", "*.outbrain.com",
		},
		"FamilySafe Protection": {
			"pornhub.com", "*.pornhub.com", "xvideos.com", "*.xvideos.com",
			"xnxx.com", "*.xnxx.com", "xhamster.com", "*.xhamster.com",
			"redtube.com", "*.redtube.com", "youporn.com", "*.youporn.com",
			"onlyfans.com", "*.onlyfans.com",
		},
		RuleDownloads: PresetDownloads,
	}
}
