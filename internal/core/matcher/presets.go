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
	{Key: "enable_riot", Name: "Riot Games & Valorant", Category: "Gaming", Description: "Valorant, League of Legends, TFT, Riot Client & Vanguard (patch CDNs vetoed unless Downloads ON)", DefaultOn: true},
	{Key: "enable_epic", Name: "Epic Games & Fortnite", Category: "Gaming", Description: "Fortnite, Epic Launcher, EOS, Fab, Rocket League & Fall Guys (download CDNs vetoed unless Downloads ON)", DefaultOn: true},
	{Key: "enable_steam", Name: "Steam & Valve", Category: "Gaming", Description: "Steam Store, Community, Chat, CS2, Dota 2 & Matchmaking (depots vetoed unless Downloads ON)", DefaultOn: true},
	{Key: "enable_pubg", Name: "PUBG & Krafton", Category: "Gaming", Description: "PUBG PC, PUBG Mobile, Level Infinite & Krafton services", DefaultOn: true},
	{Key: "enable_call_of_duty", Name: "Call of Duty & Activision", Category: "Gaming", Description: "Warzone, MW/BO6, Call of Duty Mobile & Demonware", DefaultOn: true},
	{Key: "enable_supercell", Name: "Supercell (Clash / Brawl)", Category: "Gaming", Description: "Clash of Clans, Clash Royale, Brawl Stars, Squad Busters & Hay Day", DefaultOn: true},
	{Key: "enable_ea", Name: "EA Sports & Origin", Category: "Gaming", Description: "EA App, FC 25, Apex Legends, Battlefield & Origin", DefaultOn: true},
	{Key: "enable_blizzard", Name: "Blizzard & Battle.net", Category: "Gaming", Description: "Overwatch 2, World of Warcraft, Diablo IV, StarCraft & Hearthstone", DefaultOn: true},
	{Key: "enable_ubisoft", Name: "Ubisoft Connect", Category: "Gaming", Description: "Rainbow Six Siege, Assassin's Creed & Ubisoft Connect/Uplay", DefaultOn: true},
	{Key: "enable_rockstar", Name: "Rockstar Games & GTA", Category: "Gaming", Description: "GTA Online, Red Dead Online, Launcher & Social Club", DefaultOn: true},
	{Key: "enable_xbox", Name: "Xbox Live & Game Pass", Category: "Consoles", Description: "Xbox Series X/S auth, Live, Game Pass, PlayFab & Cloud Gaming", DefaultOn: true},
	{Key: "enable_playstation", Name: "PlayStation Network", Category: "Consoles", Description: "PS4/PS5 PSN auth, Store, Sony account & Party services", DefaultOn: true},
	{Key: "enable_nintendo", Name: "Nintendo Switch Online", Category: "Consoles", Description: "Nintendo eShop, Account & Switch Online matchmaking", DefaultOn: true},
	{Key: "enable_roblox", Name: "Roblox", Category: "Gaming", Description: "Roblox web, client auth, assets & game join APIs", DefaultOn: true},
	{Key: "enable_shooters_extra", Name: "Tactical Shooters Extra", Category: "Gaming", Description: "Escape from Tarkov, The Finals, Delta Force, Helldivers 2, War Thunder, Wargaming & Hunt", DefaultOn: true},
	{Key: "enable_anime_gacha", Name: "Anime, Gacha & MMORPG", Category: "Gaming", Description: "Genshin, HSR, ZZZ, Wuthering Waves, PoE, Warframe, FFXIV, ESO, WB Games & Lost Ark", DefaultOn: true},
	{Key: "enable_sports_racing", Name: "Sports, Fighting & Racing", Category: "Gaming", Description: "eFootball, Tekken 8, Street Fighter 6, Forza, Assetto Corsa & F1", DefaultOn: true},
	{Key: "enable_coop_survival", Name: "Co-op & Survival", Category: "Gaming", Description: "Rust, DayZ, Dead by Daylight, Minecraft & Terraria", DefaultOn: true},
	{Key: "enable_platforms_extra", Name: "Anti-Cheat & Cloud Gaming", Category: "Platforms", Description: "FACEIT AC, EAC, BattlEye, NVIDIA/GeForce NOW, Boosteroid, CurseForge, Modrinth, GOG, Razer & SteelSeries", DefaultOn: true},
	{Key: "enable_discord", Name: "Discord & Voice", Category: "Communication", Description: "Discord App, Gateway, CDN & Anti-Filter Relay (UDP voice stays direct)", DefaultOn: true},
	{Key: "enable_spotify", Name: "Spotify", Category: "Media", Description: "Spotify login, playlists & audio streaming", DefaultOn: true},
	{Key: "enable_soundcloud", Name: "SoundCloud", Category: "Media", Description: "SoundCloud web, API & streams", DefaultOn: true},
	{Key: "enable_twitch", Name: "Twitch", Category: "Media", Description: "Twitch streams, chat & Drops", DefaultOn: true},
	{Key: "enable_kick", Name: "Kick", Category: "Media", Description: "Kick streaming & chat", DefaultOn: true},
	{Key: "enable_google", Name: "Google & YouTube", Category: "Web & AI", Description: "Google, YouTube, Gmail, Drive, Gemini, NotebookLM & Antigravity (dl.google/gvt* in Downloads)", DefaultOn: true},
	{Key: "enable_ai", Name: "AI Platforms (OpenAI / Claude)", Category: "Web & AI", Description: "OpenAI/ChatGPT/Sora, Claude, Perplexity, Grok, Cursor, Windsurf, Midjourney, ElevenLabs, Suno & Copilot", DefaultOn: true},
	{Key: "enable_social", Name: "Social & Messaging", Category: "Communication", Description: "X, Instagram, Facebook, Threads, Bluesky, WhatsApp, Telegram, Signal, Reddit, Netflix, Disney+ & Medium", DefaultOn: true},
	{Key: "enable_dev403", Name: "Developer 403 Bypass", Category: "Developer", Description: "Docker/GHCR/GCR/Quay, K8s, NPM, PyPI, Go, Rust, Flutter/Dart, GitLab, JetBrains, Figma, Adobe, Unity, Oracle & Cloud", DefaultOn: true},
	{Key: "enable_adblock", Name: "AdBlock & Tracker Sinkhole", Category: "Filtering", Description: "Blocks telemetry, ad networks & analytics trackers", DefaultOn: false},
	{Key: "enable_familysafe", Name: "FamilySafe Protection", Category: "Filtering", Description: "Blocks adult & explicit domains at DNS level", DefaultOn: false},
	{Key: "enable_downloads", Name: RuleDownloads, Category: "Bandwidth Policy", Description: "Proxy multi-GB game depots & SDK installers (OFF by default to save VPS bandwidth)", DefaultOn: false},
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
		return []string{"cm.steampowered.com (binary socket stays direct)", "steamcontent.com / steamcdn-a.akamaihd.net (CDN veto unless Downloads ON)"}
	case "Epic Games & Fortnite":
		return []string{"cdn1..3.epicgames.com, cdn*.unrealengine.com, download*.epicgames.com (CDN veto unless Downloads ON)", "*.epicgamescdn.com, egdownload.fastly-edge.com, epicgames-download*.akamaized.net (CDN veto unless Downloads ON)"}
	case "Riot Games & Valorant":
		return []string{"*.dyn.riotcdn.net, l3cdn.riotgames.com, riotgamespatcher-a.akamaihd.net (CDN veto unless Downloads ON)"}
	case "Google & YouTube":
		return []string{"dl.google.com, gvt1.com, gvt2.com (moved to Downloads veto — enable Downloads for SDK/Chrome 403)"}
	case RuleDownloads:
		return []string{"When disabled: matched bulk game patch CDNs & SDK installers stay DIRECT to save bandwidth."}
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
			"riotgames.com", "*.riotgames.com", "riotgames.es", "riotgames.info",
			"riotcdn.net", "*.riotcdn.net", "riotcdn.com", "*.riotcdn.com",
			"playvalorant.com", "*.playvalorant.com", "leagueoflegends.com", "*.leagueoflegends.com",
			"pvp.net", "*.pvp.net", "riot.com", "*.riot.com",
			"lolesports.com", "*.lolesports.com", "teamfighttactics.com", "*.teamfighttactics.com",
		},
		"Epic Games & Fortnite": {
			"epicgames.com", "*.epicgames.com", "epicgames.dev", "*.epicgames.dev",
			"fortnite.com", "*.fortnite.com", "unrealengine.com", "*.unrealengine.com",
			"fab.com", "*.fab.com",
			"rocketleague.com", "*.rocketleague.com", "fallguys.com", "*.fallguys.com",
			"ol.epicgames.com", "account-public-service-prod03.ol.epicgames.com",
			"launcher-public-service-prod06.ol.epicgames.com",
		},
		"Steam & Valve": {
			"steampowered.com", "*.steampowered.com", "steamcommunity.com", "*.steamcommunity.com",
			"steamstatic.com", "*.steamstatic.com", "steam-api.com", "*.steam-api.com",
			"steam-chat.com", "*.steam-chat.com", "steam.tv", "*.steam.tv",
			"steamgames.com", "*.steamgames.com", "steamserver.net", "*.steamserver.net",
			"steamusercontent.com", "*.steamusercontent.com", "steamstat.us",
			"valvesoftware.com", "*.valvesoftware.com", "valve.net", "*.valve.net",
			"counter-strike.net", "*.counter-strike.net",
			"dota2.com", "*.dota2.com", "steamdeck.com", "*.steamdeck.com",
		},
		"PUBG & Krafton": {
			"pubg.com", "*.pubg.com", "krafton.com", "*.krafton.com",
			"pubgmobile.com", "*.pubgmobile.com", "gpubgm.com", "*.gpubgm.com",
			"proximabeta.com", "*.proximabeta.com", "igamecj.com", "*.igamecj.com",
			"amsoveasea.com", "*.amsoveasea.com", "levelinfinite.com", "*.levelinfinite.com",
			"intlgame.com", "*.intlgame.com", "battlegrounds.pubg.com",
		},
		"Call of Duty & Activision": {
			"callofduty.com", "*.callofduty.com", "activision.com", "*.activision.com",
			"demonware.net", "*.demonware.net", "treyarch.com", "*.treyarch.com",
			"infinityward.com", "*.infinityward.com", "sledgehammergames.com", "*.sledgehammergames.com",
			"codmobile.com", "*.codmobile.com",
		},
		"Supercell (Clash / Brawl)": {
			"supercell.com", "*.supercell.com", "supercellid.com", "*.supercellid.com",
			"supercellstore.com", "*.supercellstore.com",
			"clash.com", "*.clash.com", "clashofclans.com", "*.clashofclans.com",
			"clashroyale.com", "*.clashroyale.com", "brawlstars.com", "*.brawlstars.com",
			"brawlstarsgame.com", "*.brawlstarsgame.com", "squadbusters.com", "*.squadbusters.com",
			"hayday.com", "*.hayday.com", "boombeach.com", "*.boombeach.com",
			"game.clashofclans.com", "game.clashroyaleapp.com",
		},
		"Discord & Voice": {
			"discord.com", "*.discord.com", "discordapp.com", "*.discordapp.com",
			"discord.gg", "*.discord.gg", "discordapp.net", "*.discordapp.net",
			"discordcdn.com", "*.discordcdn.com", "discord.co", "discord.new", "discord.gift",
			"discordstatus.com", "dis.gd",
			"discordactivities.com", "*.discordactivities.com", "discordsays.com", "*.discordsays.com",
		},
		"EA Sports & Origin": {
			"ea.com", "*.ea.com", "origin.com", "*.origin.com",
			"tnt-ea.com", "*.tnt-ea.com", "easports.com", "*.easports.com",
			"battlefield.com", "*.battlefield.com", "apexlegends.com", "*.apexlegends.com",
			"eaplay.com", "*.eaplay.com", "eahelp.com", "*.eahelp.com",
			"respawn.com", "*.respawn.com", "bioware.com", "*.bioware.com",
		},
		"Blizzard & Battle.net": {
			"blizzard.com", "*.blizzard.com", "battle.net", "*.battle.net",
			"worldofwarcraft.com", "*.worldofwarcraft.com", "playoverwatch.com", "*.playoverwatch.com",
			"overwatch.com", "*.overwatch.com", "diablo.com", "*.diablo.com",
			"diablo4.blizzard.com", "starcraft2.com", "*.starcraft2.com",
			"hearthstone.com", "*.hearthstone.com",
		},
		"Ubisoft Connect": {
			"ubisoft.com", "*.ubisoft.com", "ubisoft.org", "*.ubisoft.org",
			"ubi.com", "*.ubi.com", "uplay.com", "*.uplay.com",
			"ubisoftconnect.com", "*.ubisoftconnect.com", "rainbow6.com", "*.rainbow6.com",
		},
		"Rockstar Games & GTA": {
			"rockstargames.com", "*.rockstargames.com", "rockstargames.net", "*.rockstargames.net",
			"rockstar.com", "*.rockstar.com", "rsg.sc", "*.rsg.sc",
			"launcher.rockstargames.net", "socialclub.rockstargames.com", "prod.ros.rockstargames.com",
		},
		"Xbox Live & Game Pass": {
			"xboxlive.com", "*.xboxlive.com", "xbox.com", "*.xbox.com",
			"xboxservices.com", "*.xboxservices.com", "xboxab.com", "*.xboxab.com",
			"msgamestudios.com", "*.msgamestudios.com",
			"login.live.com", "account.live.com", "login.microsoftonline.com",
			"msauth.net", "*.msauth.net", "msftauth.net", "*.msftauth.net",
			"playfab.com", "*.playfab.com", "playfabapi.com", "*.playfabapi.com",
		},
		"PlayStation Network": {
			"playstation.com", "*.playstation.com", "playstation.net", "*.playstation.net",
			"playstation.org", "*.playstation.org",
			"sonyentertainmentnetwork.com", "*.sonyentertainmentnetwork.com",
			"sony.com", "*.sony.com", "sony.net", "*.sony.net",
			"sie.sony.com", "psn.com", "*.psn.com",
		},
		"Nintendo Switch Online": {
			"nintendo.com", "*.nintendo.com", "nintendo.net", "*.nintendo.net",
			"nintendowifi.net", "*.nintendowifi.net", "nintendo-europe.com", "*.nintendo-europe.com",
		},
		"Roblox": {
			"roblox.com", "*.roblox.com", "roblox.net", "*.roblox.net",
			"rbxcdn.com", "*.rbxcdn.com", "robloxlabs.com", "*.robloxlabs.com",
		},
		"Tactical Shooters Extra": {
			"escapefromtarkov.com", "*.escapefromtarkov.com", "battlestategames.com", "*.battlestategames.com",
			"eft-store.com", "*.eft-store.com",
			"reachthefinals.com", "*.reachthefinals.com", "embark-studios.com", "*.embark-studios.com",
			"playdeltaforce.com", "*.playdeltaforce.com", "arrowheadgamestudios.com", "*.arrowheadgamestudios.com",
			"huntshowdown.com", "*.huntshowdown.com", "arenabreakoutinfinite.com", "*.arenabreakoutinfinite.com",
			"warthunder.com", "*.warthunder.com", "gaijin.net", "*.gaijin.net",
			"wargaming.net", "*.wargaming.net", "worldoftanks.eu", "*.worldoftanks.eu", "worldoftanks.com", "*.worldoftanks.com",
		},
		"Anime, Gacha & MMORPG": {
			"hoyoverse.com", "*.hoyoverse.com", "mihoyo.com", "*.mihoyo.com", "hoyolab.com", "*.hoyolab.com",
			"yuanshen.com", "*.yuanshen.com", "starrails.com", "*.starrails.com",
			"zenlesszonezero.com", "*.zenlesszonezero.com", "honkaiimpact3.com", "*.honkaiimpact3.com",
			"genshin.hoyoverse.com", "hsr.hoyoverse.com", "zenless.hoyoverse.com",
			"kurogames.com", "*.kurogames.com", "kurogame.com", "*.kurogame.com",
			"aki-game.net", "*.aki-game.net", "aki-game2.net", "*.aki-game2.net",
			"wutheringwaves.kurogames.com",
			"pathofexile.com", "*.pathofexile.com", "warframe.com", "*.warframe.com",
			"playlostark.com", "*.playlostark.com", "playthroneandliberty.com", "*.playthroneandliberty.com",
			"finalfantasyxiv.com", "*.finalfantasyxiv.com", "naeu.playblackdesert.com",
			"elderscrollsonline.com", "*.elderscrollsonline.com", "arenanetworks.com", "*.arenanetworks.com",
			"wbgames.com", "*.wbgames.com",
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
			"faceit.com", "*.faceit.com", "easy.ac", "*.easy.ac",
			"easyanticheat.net", "*.easyanticheat.net", "download-alt.easyanticheat.net",
			"eac-cdn.com", "*.eac-cdn.com", "download.eac-cdn.com",
			"battleye.com", "*.battleye.com",
			"geforcenow.com", "*.geforcenow.com", "nvidiagrid.net", "*.nvidiagrid.net",
			"nvidia.com", "*.nvidia.com", "nvidia.co.uk", "nvidia.fr",
			"geforce.com", "*.geforce.com", "geforce.co.uk",
			"boosteroid.com", "*.boosteroid.com", "parsec.app", "*.parsec.app",
			"razer.com", "*.razer.com", "logitechg.com", "*.logitechg.com",
			"corsair.com", "*.corsair.com", "steelseries.com", "*.steelseries.com",
			"overwolf.com", "*.overwolf.com", "curseforge.com", "*.curseforge.com",
			"modrinth.com", "*.modrinth.com", "nexusmods.com", "*.nexusmods.com",
			"itch.io", "*.itch.io", "gog.com", "*.gog.com",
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
			"gemini.google.com", "gemini.google", "*.gemini.google",
			"aistudio.google.com", "ai.google", "*.ai.google", "ai.studio", "*.ai.studio",
			"notebooklm.google", "*.notebooklm.google", "notebooklm.google.com",
			"antigravity.google", "*.antigravity.google",
			"antigravity-unleash.goog", "*.antigravity-unleash.goog",
			"usercontent.goog", "*.usercontent.goog",
		},
		"AI Platforms (OpenAI / Claude)": {
			"openai.com", "*.openai.com", "openai.com.cdn.cloudflare.net", "chatgpt.com", "*.chatgpt.com",
			"chatgpt.livekit.cloud", "oaistatic.com", "*.oaistatic.com",
			"oaiusercontent.com", "*.oaiusercontent.com", "sora.com", "*.sora.com",
			"anthropic.com", "*.anthropic.com", "servd-anthropic-website.b-cdn.net",
			"claude.ai", "*.claude.ai", "claude.com", "*.claude.com", "claude.app", "claude.dev",
			"claudeusercontent.com", "*.claudeusercontent.com",
			"claudemcpclient.com", "*.claudemcpclient.com", "claudemcpcontent.com", "*.claudemcpcontent.com",
			"perplexity.ai", "*.perplexity.ai", "perplexity.com", "*.perplexity.com", "pplx.ai", "*.pplx.ai",
			"x.ai", "*.x.ai", "grok.com", "*.grok.com",
			"deepseek.com", "*.deepseek.com", "mistral.ai", "*.mistral.ai",
			"openrouter.ai", "*.openrouter.ai", "huggingface.co", "*.huggingface.co",
			"cursor.sh", "*.cursor.sh", "cursor.com", "*.cursor.com",
			"cursorapi.com", "*.cursorapi.com", "cursor-cdn.com", "*.cursor-cdn.com", "cursorvm.com", "*.cursorvm.com",
			"codeium.com", "*.codeium.com", "codeiumdata.com", "*.codeiumdata.com",
			"windsurf.com", "*.windsurf.com", "windsurf.build",
			"midjourney.com", "*.midjourney.com", "elevenlabs.io", "*.elevenlabs.io",
			"suno.com", "*.suno.com", "runwayml.com", "*.runwayml.com",
			"groq.com", "*.groq.com", "groqcloud.com", "*.groqcloud.com",
			"cohere.com", "*.cohere.com", "cohere.ai", "together.ai", "*.together.ai",
			"replicate.com", "*.replicate.com", "poe.com", "*.poe.com",
			"v0.dev", "*.v0.dev", "lovable.dev", "*.lovable.dev", "bolt.new", "*.bolt.new",
			"copilot.com", "*.copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft",
			"blackbox.ai", "*.blackbox.ai", "nousresearch.com", "*.nousresearch.com", "flux.ai", "*.flux.ai",
			"kaggle.com", "*.kaggle.com",
		},
		"Social & Messaging": {
			"x.com", "*.x.com", "twitter.com", "*.twitter.com", "twimg.com", "*.twimg.com",
			"instagram.com", "*.instagram.com", "cdninstagram.com", "*.cdninstagram.com",
			"threads.net", "*.threads.net", "facebook.com", "*.facebook.com", "fbcdn.net", "*.fbcdn.net",
			"reddit.com", "*.reddit.com", "redd.it", "redditstatic.com", "*.redditstatic.com",
			"bsky.app", "*.bsky.app", "bsky.social", "*.bsky.social",
			"whatsapp.com", "*.whatsapp.com", "whatsapp.net", "*.whatsapp.net",
			"signal.org", "*.signal.org",
			"web.telegram.org", "t.me", "telegram.org", "*.telegram.org",
			"linkedin.com", "*.linkedin.com", "licdn.com", "*.licdn.com",
			"medium.com", "*.medium.com", "imgur.com", "*.imgur.com",
			"patreon.com", "*.patreon.com", "substack.com", "*.substack.com",
			"pinterest.com", "*.pinterest.com", "pinimg.com", "*.pinimg.com",
			"vimeo.com", "*.vimeo.com", "quora.com", "*.quora.com",
			"netflix.com", "*.netflix.com", "nflxvideo.net", "*.nflxvideo.net",
			"disneyplus.com", "*.disneyplus.com", "disney.com", "*.disney.com",
			"crunchyroll.com", "*.crunchyroll.com",
		},
		"Developer 403 Bypass": {
			// Containers & Registries
			"docker.io", "*.docker.io", "docker.com", "*.docker.com", "dockerstatic.com", "*.dockerstatic.com",
			"registry-1.docker.io", "production.cloudflare.docker.com",
			"ghcr.io", "*.ghcr.io", "gcr.io", "*.gcr.io", "quay.io", "*.quay.io",
			"k8s.io", "*.k8s.io", "pkgs.k8s.io", "registry.k8s.io",
			// Package Managers & Languages
			"npmjs.org", "*.npmjs.org", "npmjs.com", "*.npmjs.com",
			"pypi.org", "*.pypi.org", "pythonhosted.org", "*.pythonhosted.org", "python.org", "*.python.org",
			"gradle.org", "*.gradle.org", "maven.org", "*.maven.org", "nuget.org", "*.nuget.org",
			"rubygems.org", "*.rubygems.org", "crates.io", "*.crates.io", "rust-lang.org", "*.rust-lang.org",
			"golang.org", "*.golang.org", "proxy.golang.org", "sum.golang.org", "pkg.go.dev",
			"anaconda.com", "*.anaconda.com", "anaconda.org", "*.anaconda.org", "conda.io", "*.conda.io",
			"android.com", "*.android.com", "dart.dev", "*.dart.dev", "dartlang.org", "*.dartlang.org",
			"flutter.dev", "*.flutter.dev", "flutter.io", "*.flutter.io",
			// Dev Platforms, IDEs & VCS
			"githubcopilot.com", "*.githubcopilot.com", "visualstudio.com", "*.visualstudio.com",
			"gitlab.com", "*.gitlab.com", "gitlab.io", "*.gitlab.io", "gitlab-static.net", "*.gitlab-static.net",
			"jetbrains.com", "*.jetbrains.com", "jetbrains.ai", "*.jetbrains.ai", "intellij.net", "*.intellij.net",
			"hashicorp.com", "*.hashicorp.com", "terraform.io", "*.terraform.io",
			"postman.com", "*.postman.com", "postman.co", "*.postman.co", "getpostman.com", "*.getpostman.com",
			"atlassian.com", "*.atlassian.com", "atlassian.net", "*.atlassian.net",
			// Design, Game Engines & Creative
			"figma.com", "*.figma.com", "canva.com", "*.canva.com",
			"adobe.com", "*.adobe.com", "adobe.io", "*.adobe.io",
			"adobelogin.com", "*.adobelogin.com", "adobecc.com", "*.adobecc.com", "adobeexchange.com", "*.adobeexchange.com",
			"unity.com", "*.unity.com", "unity3d.com", "*.unity3d.com",
			"blender.org", "*.blender.org", "sketchfab.com", "*.sketchfab.com",
			"mathworks.com", "*.mathworks.com", "autodesk.com", "*.autodesk.com",
			// Cloud, DB, Observability & Infra
			"firebase.com", "*.firebase.com", "firebaseio.com", "*.firebaseio.com", "firebaseapp.com", "*.firebaseapp.com",
			"oracle.com", "*.oracle.com", "oraclecloud.com", "*.oraclecloud.com",
			"vmware.com", "*.vmware.com", "broadcom.com", "*.broadcom.com",
			"elastic.co", "*.elastic.co", "mongodb.com", "*.mongodb.com", "mongodb.org", "*.mongodb.org",
			"grafana.com", "*.grafana.com", "grafana.net", "*.grafana.net", "sentry.io", "*.sentry.io",
			"digitalocean.com", "*.digitalocean.com",
			"vercel.com", "*.vercel.com", "vercel.app", "*.vercel.app",
			"netlify.com", "*.netlify.com", "netlify.app", "*.netlify.app",
			"render.com", "*.render.com", "fly.io", "*.fly.io",
			"supabase.com", "*.supabase.com", "supabase.co", "*.supabase.co",
			// Hardware, Work & Payments
			"amd.com", "*.amd.com", "intel.com", "*.intel.com", "xilinx.com", "*.xilinx.com", "cisco.com", "*.cisco.com",
			"slack.com", "*.slack.com", "slack-edge.com", "*.slack-edge.com",
			"zoom.us", "*.zoom.us", "notion.so", "*.notion.so", "linear.app", "*.linear.app",
			"stripe.com", "*.stripe.com", "stripe.network", "*.stripe.network",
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
