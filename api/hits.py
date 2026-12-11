"""Anonymous visit counting. Counts page loads and approximate unique visitors per day and sends the daily totals to the
Collect & Crawl hub. No IP address, cookie or id is stored or sent: a visitor is a hash of IP + browser + day, made with a random
salt that exists only in memory and changes every day. Alongside the totals it counts coarse, anonymous breakdowns of page loads: device, browser, operating system, where the visit
came from (the referring site's host only) and, if HIT_GEO=1, country. Nothing that identifies a visitor is kept.
Does nothing unless HIT_KEY is set."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import atexit
import threading
import time
import urllib.request
from datetime import datetime, timezone

log = logging.getLogger("hits")
SITE = os.getenv("HIT_SITE", "")
HUB = os.getenv("HIT_HUB", "https://collectandcrawl.cloud")
KEY = os.getenv("HIT_KEY", "")
SITE_HOSTS = ("cardcrawl.cloud", "recordcrawl.cloud", "bladecrawl.cloud", "coincrawl.cloud", "comiccrawl.cloud", "hauntings.cloud", "collectandcrawl.cloud")
EVERY = 600
SKIP = ("bot", "crawl", "spider", "slurp", "preview", "fetch", "monitor", "curl", "python", "wget", "http", "scan", "check",
        "probe", "uptime", "pingdom", "headless", "phantom", "lighthouse", "java", "go-", "axios", "node", "libwww", "okhttp",
        "facebookexternalhit", "twitter", "slack", "discord", "whatsapp", "telegram", "google", "bing", "yandex", "baidu",
        "semrush", "ahrefs", "mj12", "petal", "censys", "shodan", "zgrab", "nmap", "masscan", "expanse")

_lock = threading.Lock()
_day = ""
_salt = b""
_seen: set[str] = set()
_pending: dict[str, dict] = {}  # day -> {"v": views, "u": uniques, "d": {dimension: {value: count}}} not yet sent
MAX_VALUES = 40  # distinct values kept per dimension per day; the rest count as "other" (a faked Referer cannot flood the table)
GEO = os.getenv("HIT_GEO", "") == "1"  # country lookup; loads about 45 MB, so it is opt-in per site
_geo = None
_started = False
SINK = None  # the hub sets this to store counts directly instead of posting them to itself


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _reject(request, page: bool = True) -> str:
    """Why this request does not look like a person loading a page, or "" when it does. Header checks only: a bot that fakes a
    full Chrome request still passes, which is why the site also needs a signal that comes from running JavaScript."""
    ua = request.headers.get("user-agent", "")
    low = ua.lower()
    if not ua.startswith("Mozilla/"):
        return "not a browser (script, tool or checker)"
    if any(w in low for w in SKIP):
        return "bot, crawler or link preview"
    if not page:  # the small script that reports screen size: sent by a browser that ran our JavaScript, so no page-load headers
        return ""
    if "text/html" not in request.headers.get("accept", ""):
        return "not asking for a web page"
    h = request.headers
    if "prefetch" in (h.get("purpose", "") + h.get("sec-purpose", "")).lower():
        return "browser prefetch"
    if h.get("sec-fetch-mode", "navigate") != "navigate" or h.get("sec-fetch-dest", "document") != "document":
        return "not a top-level page load"
    return ""


def is_human(request) -> bool:
    return not _reject(request)


def _device(low: str) -> str:
    if "ipad" in low or "tablet" in low or ("android" in low and "mobile" not in low):
        return "tablet"
    return "mobile" if ("mobi" in low or "iphone" in low or "android" in low) else "desktop"


def _browser(low: str) -> str:
    for key, name in (("edg/", "Edge"), ("edga/", "Edge"), ("edgios/", "Edge"), ("samsungbrowser", "Samsung Internet"), ("opr/", "Opera"), ("firefox", "Firefox"), ("fxios", "Firefox"),
                      ("duckduckgo", "DuckDuckGo"), ("crios", "Chrome"), ("chrome", "Chrome"), ("safari", "Safari")):
        if key in low:
            return name
    return "Other"


def _os(low: str) -> str:
    for key, name in (("iphone", "iOS"), ("ipad", "iOS"), ("android", "Android"), ("windows", "Windows"), ("mac os", "macOS"), ("cros", "ChromeOS"), ("linux", "Linux")):
        if key in low:
            return name
    return "Other"


def _source(request) -> str:
    """Where the visitor came from: our own link tag (?from=), else the referring site's host only (never the path or query)."""
    tag = re.sub(r"[^a-z0-9.\-]", "", request.query_params.get("from", "").lower())[:40]
    if tag:
        return "link: " + tag.replace(".cloud", "")
    host = re.sub(r"^https?://(?:www\.)?([^/:?#]+).*$", r"\1", request.headers.get("referer", "").lower())
    if not host or host == request.headers.get("referer", "").lower():
        return "direct"
    if host.endswith(SITE_HOSTS):
        return "this site"
    return host[:40]


def _country(ip: str) -> str:
    global _geo
    if not GEO or not ip:
        return ""
    try:
        if _geo is None:
            from geoip2fast import GeoIP2Fast
            _geo = GeoIP2Fast(verbose=False)
        r = _geo.lookup(ip)
        return r.country_name if r.country_code not in ("", "--", None) else "unknown"
    except Exception:
        return ""


def _describe(request, ip: str, path: str | None = None) -> dict[str, str]:
    low = request.headers.get("user-agent", "").lower()
    now = datetime.now(timezone.utc)
    out = {"device": _device(low), "browser": _browser(low), "os": _os(low), "source": _source(request),
           "hour": now.strftime("%H") + ":00 UTC", "weekday": now.strftime("%a")}
    if _page(path):
        out["page"] = _page(path)
    c = _country(ip)  # the IP is looked up and dropped here; only the country name is kept
    if c:
        out["country"] = c
    return out


def _page(path: str | None) -> str:
    if not path:
        return ""
    p = "/" + path.strip("/").split("?")[0]
    parts = p.split("/")
    return ("/" + parts[1] + "/*") if len(parts) > 2 else p[:40]


def _screen(w: int) -> str:
    if w <= 0:
        return ""
    for top, name in ((480, "Phone (under 480px)"), (768, "Large phone (480-767px)"), (1024, "Tablet (768-1023px)"), (1440, "Laptop (1024-1439px)")):
        if w < top:
            return name
    return "Large screen (1440px+)"


VISITOR = {"new": "New visitor", "same": "Back the same day", "week": "Back within a week", "older": "Back after more than a week"}


def beacon(request, width: int, visitor: str = "") -> None:
    """One call per page load from the browser, after the page has been visible for two seconds. Adds the screen size. Only a
    browser that ran our JavaScript can send it, so it is also a sign that a person (or a full browser) is there."""
    if not (KEY and SITE) or _reject(request, page=False) or not _screen(width):
        return
    d = _today()
    with _lock:
        b = _pending.setdefault(d, {"v": 0, "u": 0, "d": {}})["d"].setdefault("screen", {})
        v = _screen(width)
        b[v] = b.get(v, 0) + 1
        if visitor in VISITOR:  # a label worked out in the browser from its own last-visit date; no id is sent or kept
            vb = _pending[d]["d"].setdefault("visitor", {})
            vb[VISITOR[visitor]] = vb.get(VISITOR[visitor], 0) + 1
    _ensure_thread()


def record(request, path: str | None = None) -> None:
    """Count one page load. Requests that do not look like a person are tallied by reason only, so the admin page can show how
    much traffic was filtered out."""
    global _day, _salt, _seen
    if not (KEY and SITE):
        return
    why = _reject(request)
    if why:
        with _lock:
            d = _today()
            b = _pending.setdefault(d, {"v": 0, "u": 0, "d": {}})["d"].setdefault("filtered", {})
            b[why] = b.get(why, 0) + 1
        _ensure_thread()
        return
    ua = request.headers.get("user-agent", "")
    ip = request.headers.get("fly-client-ip") or (request.client.host if request.client else "")
    dims = _describe(request, ip, path)
    with _lock:
        d = _today()
        if d != _day:
            _day, _salt, _seen = d, secrets.token_bytes(16), set()
        h = hashlib.sha256(_salt + ip.encode() + b"|" + ua.encode()).hexdigest()
        p = _pending.setdefault(d, {"v": 0, "u": 0, "d": {}})
        p["v"] += 1
        if h not in _seen:
            _seen.add(h)
            p["u"] += 1
        for dim, val in dims.items():
            bucket = p["d"].setdefault(dim, {})
            if val not in bucket and len(bucket) >= MAX_VALUES:
                val = "other"
            bucket[val] = bucket.get(val, 0) + 1
    _ensure_thread()


def _flush(timeout: int = 10) -> None:
    with _lock:
        batch = {d: v for d, v in _pending.items() if v["v"] or v["d"]}
        _pending.clear()
    for d, p in batch.items():
        try:
            if SINK:
                SINK(d, p["v"], p["u"], p["d"])
                continue
            req = urllib.request.Request(HUB.rstrip("/") + "/api/hits", method="POST",
                                         data=json.dumps({"site": SITE, "day": d, "views": p["v"], "uniques": p["u"], "dims": p["d"]}).encode(),
                                         headers={"Content-Type": "application/json", "X-Hit-Key": KEY, "User-Agent": "crawler-hits"})
            urllib.request.urlopen(req, timeout=timeout).read()
        except Exception as e:  # keep the counts and try again next time
            log.warning("hit report failed: %s", type(e).__name__)
            with _lock:
                q = _pending.setdefault(d, {"v": 0, "u": 0, "d": {}})
                q["v"] += p["v"]; q["u"] += p["u"]
                for dim, vals in p["d"].items():
                    b = q["d"].setdefault(dim, {})
                    for val, n in vals.items():
                        b[val] = b.get(val, 0) + n


def _ensure_thread() -> None:
    global _started
    if _started:
        return
    _started = True
    atexit.register(_flush, 3)  # a deploy or restart sends what is waiting instead of losing up to 10 minutes of counts

    def loop():
        while True:
            time.sleep(EVERY)
            _flush()
    threading.Thread(target=loop, daemon=True, name="hits").start()
