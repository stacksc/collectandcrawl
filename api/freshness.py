"""Monthly freshness check across the crawlers. Reads each site's public /api/search, reports coverage and rot, emails the admin."""
from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import json
import urllib.error
import urllib.request

SITES = {"CardCrawl": "https://cardcrawl.cloud", "RecordCrawl": "https://recordcrawl.cloud", "BladeCrawl": "https://bladecrawl.cloud", "CoinCrawl": "https://coincrawl.cloud", "ComicCrawl": "https://comiccrawl.cloud"}
UA = "Mozilla/5.0 (compatible; CollectCrawlFreshness/1.0)"
STALE_DAYS = 60
LINKS_PER_SITE = 40
US_STATES = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split()


def fetch_shows(base: str, timeout: int = 20) -> list[dict]:
    out, offset = [], 0
    while True:
        url = f"{base}/api/search?when=upcoming&sort=date&limit=200&offset={offset}"
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=timeout) as r:
            d = json.load(r)
        out += d.get("hits", [])
        offset += 200
        if offset >= d.get("total", 0) or not d.get("hits"):
            return out


def analyze(shows: list[dict], today: dt.date) -> dict:
    soon = (today + dt.timedelta(days=30)).isoformat()
    stale_cut = (today - dt.timedelta(days=STALE_DAYS)).isoformat()
    states = {s.get("state_abbrev") for s in shows}
    unconf = [s for s in shows if s.get("source") == "listing"]
    return {
        "upcoming": len(shows),
        "unconfirmed": len(unconf),
        "unconfirmed_soon": [f"{s['start_date']} {s['name']} ({s.get('city')}, {s.get('state_abbrev')})" for s in unconf if s["start_date"] <= soon][:15],
        "stale": [f"{s['start_date']} {s['name']} (last verified {s.get('last_verified')})" for s in shows if s.get("source") != "listing" and (s.get("last_verified") or "") < stale_cut and s["start_date"] <= (today + dt.timedelta(days=120)).isoformat()][:15],
        "next_30_days": sum(1 for s in shows if s["start_date"] <= soon),
        "last_date": max((s["start_date"] for s in shows), default=None),
        "states_empty": [x for x in US_STATES if x not in states],
    }


def check(url: str) -> str:
    """ok / blocked (bot wall, not proof of death) / dead"""
    for method in ("HEAD", "GET"):
        try:
            urllib.request.urlopen(urllib.request.Request(url, method=method, headers={"User-Agent": UA}), timeout=10)
            return "ok"
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 999):
                return "blocked"
            if method == "HEAD" and e.code in (405, 501):
                continue
            return f"dead {e.code}"
        except Exception as e:
            if method == "HEAD":
                continue
            return "blocked" if type(e).__name__ in ("RemoteDisconnected", "ConnectionResetError", "TimeoutError", "timeout") else f"dead {type(e).__name__}"
    return "dead"


def link_check(shows: list[dict]) -> list[str]:
    seen, urls = set(), []
    for s in shows:  # soonest first
        u = s.get("url")
        if u and u.startswith("http") and u not in seen:
            seen.add(u)
            urls.append((u, s))
        if len(urls) >= LINKS_PER_SITE:
            break
    with cf.ThreadPoolExecutor(6) as ex:
        res = list(ex.map(lambda t: check(t[0]), urls))
    return [f"{s['start_date']} {s['name']}: {u} ({r})" for (u, s), r in zip(urls, res) if r.startswith("dead")]


def run(today: dt.date | None = None, links: bool = True) -> dict:
    today = today or dt.datetime.now(dt.timezone.utc).date()
    report = {"date": today.isoformat(), "sites": {}}
    for name, base in SITES.items():
        try:
            shows = fetch_shows(base)
            r = analyze(shows, today)
            r["dead_links"] = link_check(shows) if links else []
        except Exception as e:
            r = {"error": type(e).__name__}
        report["sites"][name] = r
    return report


def to_text(rep: dict) -> str:
    lines = [f"Collect & Crawl freshness report, {rep['date']}", ""]
    for name, r in rep["sites"].items():
        if "error" in r:
            lines += [f"{name}: could not be read ({r['error']})", ""]
            continue
        lines += [f"{name}: {r['upcoming']} upcoming, {r['next_30_days']} in the next 30 days, latest date {r['last_date']}, {r['unconfirmed']} unconfirmed"]
        if r["states_empty"]:
            lines.append(f"  No shows in {len(r['states_empty'])} states: {' '.join(r['states_empty'])}")
        for k, t in (("unconfirmed_soon", "Unconfirmed and within 30 days (confirm these first)"), ("stale", "Not re-verified in %d days" % STALE_DAYS), ("dead_links", "Organizer links that look dead (check by hand)")):
            if r.get(k):
                lines.append(f"  {t}:")
                lines += [f"    - {x}" for x in r[k]]
        lines.append("")
    return "\n".join(lines)
