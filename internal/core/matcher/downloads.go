package matcher

// PresetDownloads holds bulk multi-gigabyte CDN depot, patch, and SDK installer domains kept DIRECT
// by default so VPS egress bandwidth and subscriber quotas are not exhausted by game patches.
// Sources include uklans/cache-domains and live Epic/HoYoverse/Kuro/Dev CDN inventories.
// When enable_downloads is turned ON (globally or per-user), these domains are proxied to bypass 403/sanctions.
var PresetDownloads = []string{
	// Steam / Valve depots
	"steamcontent.com", "*.steamcontent.com",
	"lancache.steamcontent.com",
	"client-download.steampowered.com",
	"steamcdn-a.akamaihd.net",

	// Epic Games & Unreal Engine depots (uklans/cache-domains/epicgames.txt + extra edge shards)
	"download.epicgames.com", "download2.epicgames.com", "download3.epicgames.com", "download4.epicgames.com", "download5.epicgames.com",
	"fastly-download.epicgames.com",
	"cdn1.epicgames.com", "cdn2.epicgames.com", "cdn3.epicgames.com",
	"cdn.unrealengine.com", "cdn1.unrealengine.com", "cdn2.unrealengine.com", "cdn3.unrealengine.com",
	"egdownload.fastly-edge.com",
	"epicgamescdn.com", "*.epicgamescdn.com",
	"cloudflare.epicgamescdn.com", "egs-cloudfront-chunks.epicgamescdn.com",
	"epicgames-download1.akamaized.net", "epicgames-download2.akamaized.net",
	"epicgames-download1-1251447533.file.myqcloud.com",

	// Xbox / Microsoft Store game & app delivery
	"dlassets.xboxlive.com", "dlassets2.xboxlive.com",
	"assets1.xboxlive.com", "assets2.xboxlive.com",
	"assets1.xboxlive.com.nsatc.net", "assets1.xboxlive.com.edgesuite.net",
	"d1.xboxlive.com", "xbox-mbr.xboxlive.com",
	"xvcf1.xboxlive.com", "xvcf2.xboxlive.com",
	"download.xbox.com", "download.xbox.com.edgesuite.net",
	"delivery.mp.microsoft.com", "*.delivery.mp.microsoft.com",

	// PlayStation CDN (uklans/cache-domains/sony.txt)
	"dl.playstation.net", "*.dl.playstation.net",
	"gs2.ww.prod.dl.playstation.net", "*.gs2.ww.prod.dl.playstation.net",
	"gs2.ww.prod.dl.playstation.net.edgesuite.net", "*.gs2.ww.prod.dl.playstation.net.edgesuite.net",
	"gst.prod.dl.playstation.net", "sgst.prod.dl.playstation.net",
	"gs-sec.ww.np.dl.playstation.net", "psnobj.prod.dl.playstation.net",
	"theia.dl.playstation.net", "tmdb.np.dl.playstation.net",
	"uef.np.dl.playstation.net", "vulcan.dl.playstation.net",
	"gs2-ww-prod.psn.akadns.net", "*.gs2-ww-prod.psn.akadns.net",
	"gs2.sonycoment.loris-e.llnwd.net", "*.gs2.sonycoment.loris-e.llnwd.net",
	"playstation4.sony.akadns.net",

	// Nintendo eShop & firmware updates (uklans/cache-domains/nintendo.txt)
	"*.hac.p01.d4c.nintendo.net", "*.hac.p01.eshop.nintendo.net",
	"*.hac.lp1.d4c.nintendo.net", "*.hac.lp1.eshop.nintendo.net",
	"ecs-lp1.hac.shop.nintendo.net",
	"*.wup.eshop.nintendo.net", "*.wup.shop.nintendo.net",
	"ccs.cdn.wup.shop.nintendo.net.edgesuite.net",
	"geisha-wup.cdn.nintendo.net", "geisha-wup.cdn.nintendo.net.edgekey.net",
	"idbe-wup.cdn.nintendo.net", "idbe-wup.cdn.nintendo.net.edgekey.net",
	"samurai-wup.cdn.nintendo.net", "kanzashi-wup.cdn.nintendo.net",
	"*.ctr.shop.nintendo.net",
	"*.cdn.c.shop.nintendowifi.net", "*.cdn.t.shop.nintendowifi.net",
	"*.cdn.shop.wii.com",

	// Blizzard / Battle.net (uklans/cache-domains/blizzard.txt)
	"blzddist1-a.akamaihd.net", "blzddist2-a.akamaihd.net", "blzddist3-a.akamaihd.net",
	"blizzard.vo.llnwd.net",
	"cdn.blizzard.com", "*.cdn.blizzard.com",
	"dist.blizzard.com", "dist.blizzard.com.edgesuite.net",
	"edge.blizzard.com", "edge.blizzard.top.comcast.net",
	"level3.blizzard.com", "llnw.blizzard.com",
	"nydus.battle.net",

	// Riot CDN (uklans/cache-domains/riot.txt)
	"riotgamespatcher-a.akamaihd.net", "riotgamespatcher-a.akamaihd.net.edgesuite.net",
	"l3cdn.riotgames.com", "worldwide.l3cdn.riotgames.com",
	"dyn.riotcdn.net", "*.dyn.riotcdn.net",
	"lol.dyn.riotcdn.net", "valorant.dyn.riotcdn.net",

	// EA / Origin / SWTOR (uklans/cache-domains/origin.txt)
	"origin-a.akamaihd.net", "lvlt.cdn.ea.com", "cdn-patch.swtor.com",

	// Call of Duty / Activision (uklans/cache-domains/cod.txt)
	"cod-assets.cdn.callofduty.com", "cod-assets.cdn.callofduty.com.edgesuite.net",

	// Ubisoft (uklans/cache-domains/uplay.txt)
	"cdn.ubi.com", "*.cdn.ubi.com", "ubisoftconnect.cdn.ubi.com",

	// Rockstar
	"patches.rockstargames.com",

	// Roblox installers
	"setup.rbxcdn.com", "setup-ak.rbxcdn.com", "setup-aws.rbxcdn.com",

	// GOG & Mods
	"cdn.gog.com", "gog-cdn-fastly.gog.com", "filedelivery.nexusmods.com",

	// Escape from Tarkov / BSG (uklans/cache-domains/bsg.txt)
	"cdn-11.eft-store.com", "cl-453343cd.gcdn.co",

	// Wargaming (uklans/cache-domains/wargaming.net.txt)
	"dl-wot-ak.wargaming.net", "dl-wot-cdx.wargaming.net", "dl-wot-gc.wargaming.net", "dl-wot-se.wargaming.net",
	"dl-wowp-ak.wargaming.net", "dl-wowp-cdx.wargaming.net", "dl-wowp-gc.wargaming.net", "dl-wowp-se.wargaming.net",
	"dl-wows-ak.wargaming.net", "dl-wows-cdx.wargaming.net", "dl-wows-gc.wargaming.net", "dl-wows-se.wargaming.net",
	"dl2.wargaming.net", "wg.gcdn.co", "wgus-wotasia.wargaming.net", "wgus-woteu.wargaming.net",

	// HoYoverse (Genshin Impact, Honkai: Star Rail, ZZZ, Honkai Impact 3rd)
	"autopatchhk.yuanshen.com", "autopatchos.yuanshen.com",
	"autopatchos.starrails.com", "autopatchos.zenlesszonezero.com",
	"autopatch.honkaiimpact3.com", "fastcdn.hoyoverse.com",

	// Kuro Games (Wuthering Waves)
	"hw-pcdownload-aws.aki-game.net", "hw-pcdownload-qcloud.aki-game.net", "hw-pcdownload-aliyun.aki-game.net",
	"pcdownload-wangsu.aki-game.net", "pcdownload-huoshan.aki-game.net", "pcdownload-aliyun.aki-game.net",
	"mirrors-package-mc.aki-game.net", "mirrors2-package-mc.aki-game.net",
	"prod-alicdn-gamestarter.kurogame.com",

	// Other MMO / Action game patchers (uklans/cache-domains)
	"patchcdn.pathofexile.com",
	"content.warframe.com",
	"patch-dl.ffxiv.com",
	"live.patcher.elderscrollsonline.com",
	"assetcdn.101.arenanetworks.com", "assetcdn.102.arenanetworks.com", "assetcdn.103.arenanetworks.com",
	"pls.patch.daybreakgames.com",
	"level3.nwhttppatch.crypticstudios.com",
	"cdn.zaonce.net",

	// Bulk SDK / Chrome / OS / Engine installers (toggle Downloads ON when needed for Iran 403)
	"dl.google.com", "*.dl.google.com",
	"gvt1.com", "*.gvt1.com", "gvt2.com", "*.gvt2.com",
	"download.oracle.com", "edelivery.oracle.com",
	"download.unity3d.com",
	"download.visualstudio.microsoft.com",
	"download.nvidia.com", "*.download.nvidia.com",
	"ccdl.adobe.com", "swupdl.adobe.com",
}
