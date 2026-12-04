"""Pure helper functions (no FastAPI import) so they can be tested with plain Python."""
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import socket
import time
from urllib.parse import urlparse

ALLOWED_HOSTS = {"tiktok.com", "www.tiktok.com", "m.tiktok.com", "vm.tiktok.com", "vt.tiktok.com"}


def validate_url(raw):
    """Only plain https TikTok links are accepted. We never fetch this link ourselves."""
    if not isinstance(raw, str) or len(raw) > 2000:
        return None
    raw = raw.strip()
    try:
        p = urlparse(raw)
        port = p.port
    except ValueError:
        return None
    ok = (p.scheme == "https" and p.hostname in ALLOWED_HOSTS and port is None
          and not p.username and not p.password and len(p.path) > 1)
    if not ok:
        return None
    # share links carry long tracking parameters: keep only scheme + host + path
    return "https://{}{}".format(p.hostname, p.path)


# ---------- signed, expiring download tokens (so /api/file is not an open proxy) ----------
def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


HEADER_WHITELIST = ("User-Agent", "Referer", "Cookie")


def sign_url(secret, file_url, ttl=1800, now=None, headers=None):
    body = {"u": file_url, "e": int((now or time.time()) + ttl)}
    if headers:
        body["h"] = {k: str(v)[:3000] for k, v in headers.items()
                     if k in HEADER_WHITELIST and "\r" not in str(v) and "\n" not in str(v)}
    payload = _b64u(json.dumps(body, separators=(",", ":")).encode())
    sig = _b64u(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())
    return payload + "." + sig


def verify_token_ex(secret, token, now=None):
    """Return (file_url, extra_headers) if the token is genuine and not expired, else (None, {})."""
    try:
        payload, sig = token.split(".", 1)
        expected = _b64u(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None, {}
        d = json.loads(_unb64u(payload))
        if d["e"] <= (now or time.time()) or not str(d["u"]).startswith("https://"):
            return None, {}
        hdrs = {k: v for k, v in (d.get("h") or {}).items()
                if k in HEADER_WHITELIST and isinstance(v, str) and "\r" not in v and "\n" not in v}
        return d["u"], hdrs
    except Exception:
        return None, {}


def verify_token(secret, token, now=None):
    """Return the file URL if the token is genuine and not expired, else None."""
    return verify_token_ex(secret, token, now)[0]


def is_public_https(url):
    """SSRF guard: https only, and the host must resolve to public internet addresses."""
    try:
        p = urlparse(url)
        if p.scheme != "https" or not p.hostname:
            return False
        infos = socket.getaddrinfo(p.hostname, p.port or 443, proto=socket.IPPROTO_TCP)
        return bool(infos) and all(ipaddress.ip_address(i[4][0]).is_global for i in infos)
    except (ValueError, OSError):
        return False


# ---------- provider response -> the shape the frontend expects ----------
class NoFiles(Exception):
    pass


def normalize_tikwm(payload, base="https://www.tikwm.com"):
    """TikWM-style JSON: {"code":0,"msg":"success","data":{title,cover,play,wmplay,hdplay,images?...}}.
    The watermarked `wmplay` file is never used."""
    d = payload.get("data") if isinstance(payload, dict) and payload.get("code") == 0 else None
    if not isinstance(d, dict):
        raise NoFiles((payload or {}).get("msg") if isinstance(payload, dict) else "bad response")
    if d.get("images"):
        raise NoFiles("photo")

    def absolute(u):
        if not isinstance(u, str) or not u:
            return ""
        return base + u if u.startswith("/") else u

    formats = []
    hd, sd = absolute(d.get("hdplay")), absolute(d.get("play"))
    if hd.startswith("https://"):
        formats.append({"height": 0, "label": "HD", "url": hd})
    if sd.startswith("https://") and sd != hd:
        formats.append({"height": 0, "label": "SD", "url": sd})
    if not formats:
        raise NoFiles("no files")
    thumb = absolute(d.get("cover"))
    return {"title": str(d.get("title") or "")[:200],
            "thumbnail": thumb if thumb.startswith("https://") else "",
            "formats": formats}


def normalize_ytdlp(info, cookie_for=None):
    """yt-dlp info dict -> {title, thumbnail, formats}. Watermarked ('download') formats are never used."""
    if not isinstance(info, dict):
        raise NoFiles("bad response")
    if info.get("entries"):
        raise NoFiles("photo")
    cands = []
    for f in info.get("formats") or []:
        u = f.get("url") or ""
        if not isinstance(u, str) or not u.startswith("https://"):
            continue
        if f.get("vcodec") == "none" or "m3u8" in str(f.get("protocol", "")):
            continue
        if str(f.get("format_id", "")) == "download" or "watermark" in str(f.get("format_note") or "").lower():
            continue
        cands.append(f)
    if not cands:
        raise NoFiles("no files")
    cands.sort(key=lambda f: (f.get("height") or 0, f.get("tbr") or 0), reverse=True)
    picked = [("HD", cands[0])]
    if len(cands) > 1 and cands[-1]["url"] != cands[0]["url"]:
        picked.append(("SD", cands[-1]))
    formats = []
    for label, f in picked:
        hdrs = {k: v for k, v in (f.get("http_headers") or {}).items() if k in HEADER_WHITELIST}
        if cookie_for:
            ck = cookie_for(f["url"])
            if ck:
                hdrs["Cookie"] = ck
        formats.append({"height": f.get("height") or 0, "label": label, "url": f["url"], "headers": hdrs})
    thumb = info.get("thumbnail") or ""
    return {"title": str(info.get("title") or info.get("description") or "")[:200],
            "thumbnail": thumb if isinstance(thumb, str) and thumb.startswith("https://") else "",
            "formats": formats}


def normalize_generic(data):
    """Generic provider shape: {title, thumbnail, formats:[{height, url}]}."""
    formats = []
    for f in (data.get("formats") or []) if isinstance(data, dict) else []:
        u, h = f.get("url", ""), f.get("height")
        if isinstance(h, int) and h >= 0 and isinstance(u, str) and u.startswith("https://"):
            formats.append({"height": h, "url": u})
    if not formats:
        raise NoFiles("no files")
    thumb = data.get("thumbnail", "")
    return {"title": str(data.get("title", ""))[:200],
            "thumbnail": thumb if isinstance(thumb, str) and thumb.startswith("https://") else "",
            "formats": sorted(formats, key=lambda x: x["height"])}


class RateLimiter:
    """Sliding-window limiter per key, kept in memory (resets when the server restarts)."""

    def __init__(self, limit, window):
        self.limit, self.window, self.hits = limit, window, {}

    def allow(self, key, now=None):
        now = now or time.time()
        arr = [t for t in self.hits.get(key, []) if now - t < self.window]
        arr.append(now)
        self.hits[key] = arr
        if len(self.hits) > 5000:
            self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.window}
        return len(arr) <= self.limit


def clean(value, pattern):
    value = (value or "").strip()
    return value if re.fullmatch(pattern, value) else ""
