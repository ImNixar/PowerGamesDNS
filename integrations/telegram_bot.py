#!/usr/bin/env python3
"""PowerGamesDNS Interactive Telegram Admin Bot (REST API v2).

Required Environment Variables:
  TELEGRAM_BOT_TOKEN       BotFather token
  PGDNS_API_BASE           Base URL including hidden admin path, e.g. https://dns.example.com:28443/<16-hex>/api/v2
  PGDNS_API_KEY            Master API key (pgdns_live_...)
  TELEGRAM_ADMIN_CHAT_IDS  Comma-separated Telegram user/chat IDs allowed to control the server
  PGDNS_PUBLIC_URL         Optional public portal base URL (e.g. https://dns.example.com:28443)
"""

import html
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request


def require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return val


def parse_admin_chat_ids(raw: str) -> set[int]:
    out: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part:
            out.add(int(part))
    return out


class PowerGamesDNSClient:
    def __init__(self, api_base: str, api_key: str) -> None:
        self.api_base = api_base.rstrip("/")
        self.api_key = api_key

    def _req(self, method: str, path: str, payload: dict | None = None) -> dict:
        url = f"{self.api_base}{path}"
        headers = {"X-API-Key": self.api_key, "Accept": "application/json"}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def get_status(self) -> dict:
        return self._req("GET", "/status")

    def list_clients(self, limit: int = 50) -> dict:
        return self._req("GET", f"/clients?limit={limit}")

    def create_client(self, name: str, days: int = 30, quota_gb: float = 0.0, sync_mode: str = "secret") -> dict:
        return self._req("POST", "/clients", {
            "display_name": name,
            "days": days,
            "quota_limit_gb": quota_gb,
            "sync_mode": sync_mode,
        })

    def list_policies(self) -> dict:
        return self._req("GET", "/policies")

    def toggle_policy(self, key: str, enabled: bool) -> dict:
        return self._req("POST", "/policies", {"key": key, "enabled": enabled})

    def flush_cache(self) -> dict:
        return self._req("POST", "/cache/flush")


class TelegramBot:
    def __init__(self, bot_token: str, dns_client: PowerGamesDNSClient, admin_ids: set[int], public_url: str) -> None:
        self.tg_base = f"https://api.telegram.org/bot{bot_token}"
        self.dns = dns_client
        self.admin_ids = admin_ids
        self.public_url = public_url.rstrip("/")
        self.offset = 0

    def tg_call(self, method: str, payload: dict | None = None) -> dict:
        url = f"{self.tg_base}/{method}"
        data = json.dumps(payload or {}).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def main_keyboard(self) -> dict:
        return {
            "inline_keyboard": [
                [{"text": "📊 Status", "callback_data": "cmd_status"}, {"text": "👥 Clients", "callback_data": "cmd_clients"}],
                [{"text": "🎮 Policies", "callback_data": "cmd_policies"}, {"text": "🧹 Flush Cache", "callback_data": "cmd_flush"}],
            ]
        }

    def send(self, chat_id: int, text: str, markup: dict | None = None) -> None:
        payload: dict = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
        if markup is not None:
            payload["reply_markup"] = markup
        self.tg_call("sendMessage", payload)

    def format_card(self, c: dict, pub_ip: str) -> str:
        name = html.escape(str(c.get("display_name", "Client")))
        token = str(c.get("token", ""))
        secret = html.escape(str(c.get("register_secret", "")))
        base = self.public_url or f"http://{pub_ip}"
        portal = f"{base}/sub/{token}"
        return (
            f"⚡ <b>PowerGamesDNS Account</b>\n"
            f"👤 <b>Name:</b> {name}\n"
            f"🌐 <b>Primary DNS:</b> <code>{html.escape(pub_ip)}</code>\n"
            f"🔗 <b>Portal:</b> {html.escape(portal)}\n"
            f"🔑 <b>Register Secret:</b> <code>{secret}</code>\n"
            f"📱 <b>iOS Profile:</b> {html.escape(portal + '/profile.mobileconfig')}"
        )

    def handle_action(self, chat_id: int, text: str) -> None:
        parts = text.strip().split()
        cmd = parts[0].lower()

        if cmd in ("/start", "/help", "cmd_refresh"):
            self.send(
                chat_id,
                "<b>⚡ PowerGamesDNS Control Bot</b>\n"
                "Commands:\n"
                "<code>/status</code> — Live telemetry\n"
                "<code>/clients</code> — List subscribers\n"
                "<code>/add Name [days] [gb]</code> — Create subscriber\n"
                "<code>/policies</code> — View policy presets\n"
                "<code>/flush</code> — Flush DNS cache",
                self.main_keyboard(),
            )
            return

        if cmd in ("/status", "cmd_status"):
            st = self.dns.get_status()
            stats = st.get("stats", {})
            cache = stats.get("cache", {})
            self.send(
                chat_id,
                f"📊 <b>Engine Status</b>\n"
                f"• QPS: <code>{stats.get('qps', 0)}</code> (Total: <code>{stats.get('total_queries', 0)}</code>)\n"
                f"• Cache Hit: <code>{cache.get('hit_rate_percent', 0):.1f}%</code> ({cache.get('size', 0)} entries)\n"
                f"• Active SNI Relays: <code>{stats.get('proxy', {}).get('active_relays', 0)}</code>\n"
                f"• Public IP: <code>{html.escape(str(st.get('public_ip', '')))}</code>",
                self.main_keyboard(),
            )
            return

        if cmd in ("/clients", "cmd_clients"):
            data = self.dns.list_clients(10)
            items = data.get("items", [])
            if not items:
                self.send(chat_id, "No subscribers yet.", self.main_keyboard())
                return
            lines = ["👥 <b>Subscribers (up to 10)</b>"]
            for c in items:
                ips = ", ".join(c.get("allowed_ips") or []) or "Unbound"
                used_gb = (c.get("quota_used_bytes", 0)) / (1024 ** 3)
                lines.append(f"• <b>{html.escape(c['display_name'])}</b> — <code>{html.escape(ips)}</code> ({used_gb:.2f} GB)")
            self.send(chat_id, "\n".join(lines), self.main_keyboard())
            return

        if cmd == "/add":
            if len(parts) < 2:
                self.send(chat_id, "Usage: <code>/add PlayerName [days=30] [limit_gb=0]</code>")
                return
            name = parts[1]
            days = int(parts[2]) if len(parts) >= 3 else 30
            limit_gb = float(parts[3]) if len(parts) >= 4 else 0.0
            c = self.dns.create_client(name, days=days, quota_gb=limit_gb)
            st = self.dns.get_status()
            self.send(chat_id, self.format_card(c, st.get("public_ip", "")), self.main_keyboard())
            return

        if cmd in ("/policies", "cmd_policies"):
            pol = self.dns.list_policies().get("items", [])
            kb = []
            for p in pol[:12]:
                icon = "✅" if p.get("enabled") else "❌"
                kb.append([{"text": f"{icon} {p['name']}", "callback_data": f"tog:{p['key']}:{0 if p.get('enabled') else 1}"}])
            self.send(chat_id, "🎮 <b>Top Policy Presets</b> (tap to toggle):", {"inline_keyboard": kb})
            return

        if cmd.startswith("tog:"):
            _, key, val = cmd.split(":", 2)
            res = self.dns.toggle_policy(key, val == "1")
            self.send(chat_id, f"Updated <b>{html.escape(res.get('name', key))}</b> -> {'ON' if res.get('enabled') else 'OFF'}", self.main_keyboard())
            return

        if cmd in ("/flush", "cmd_flush"):
            self.dns.flush_cache()
            self.send(chat_id, "🧹 DNS cache flushed.", self.main_keyboard())
            return

    def poll_once(self) -> None:
        resp = self.tg_call("getUpdates", {"offset": self.offset, "timeout": 15})
        for upd in resp.get("result", []):
            self.offset = upd["update_id"] + 1
            if "message" in upd:
                msg = upd["message"]
                cid = int(msg["chat"]["id"])
                if cid not in self.admin_ids:
                    continue
                txt = msg.get("text", "")
                if txt:
                    self.handle_action(cid, txt)
            elif "callback_query" in upd:
                cq = upd["callback_query"]
                cid = int(cq["message"]["chat"]["id"])
                if cid not in self.admin_ids:
                    continue
                try:
                    self.tg_call("answerCallbackQuery", {"callback_query_id": cq["id"]})
                except Exception:
                    pass
                data = cq.get("data", "")
                if data:
                    self.handle_action(cid, data)


if __name__ == "__main__":
    bot_token = require_env("TELEGRAM_BOT_TOKEN")
    api_base = require_env("PGDNS_API_BASE")
    api_key = require_env("PGDNS_API_KEY")
    admin_ids = parse_admin_chat_ids(require_env("TELEGRAM_ADMIN_CHAT_IDS"))
    public_url = os.environ.get("PGDNS_PUBLIC_URL", "")

    bot = TelegramBot(bot_token, PowerGamesDNSClient(api_base, api_key), admin_ids, public_url)
    print("PowerGamesDNS Telegram Bot running...")
    while True:
        try:
            bot.poll_once()
        except Exception as exc:
            print(f"[BOT] poll error: {exc}")
            time.sleep(2)
