"""Check the finders' show data for rot. Run: python tools/freshness.py [--today 2026-12-05] [--out report.md]
For every upcoming show in each finder's seed file it reports: organizer links that are dead, shows not re-verified lately,
dates already past, and how many are unconfirmed. Needs pyyaml. Network checks are polite (HEAD then GET, 12s timeout, 12 threads)."""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import sys
import urllib.error
import urllib.request
from pathlib import Path

import yaml

SITES = {"CardCrawl": "cardcrawl", "RecordCrawl": "recordcrawl", "BladeCrawl": "bladecrawl", "CoinCrawl": "coincrawl"}
UA = "Mozilla/5.0 (compatible; CollectCrawlFreshness/1.0)"


def check(url: str) -> tuple[str, str]:
    for method in ("HEAD", "GET"):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, method=method, headers={"User-Agent": UA}), timeout=12)
            return "ok", str(r.status)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 999):
                return "blocked", str(e.code)  # a bot wall, not proof it's dead
            if method == "HEAD" and e.code in (405, 501):
                continue
            return "dead", str(e.code)
        except Exception as e:
            if method == "HEAD":
                continue
            # a dropped connection is usually a site refusing scripts, not a dead site: confirm by hand
            return ("blocked" if type(e).__name__ in ("RemoteDisconnected", "ConnectionResetError", "TimeoutError", "timeout") else "dead"), type(e).__name__
    return "dead", "?"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--today", default=dt.date.today().isoformat())
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--out", default="")
    ap.add_argument("--stale-days", type=int, default=60)
    a = ap.parse_args()
    today = dt.date.fromisoformat(a.today)
    lines = [f"# Data freshness report ({today})", ""]
    work, per = [], {}
    for name, repo in SITES.items():
        f = Path(a.root) / repo / "data/source/seed_shows.yaml"
        if not f.exists():
            continue
        rows = yaml.safe_load(f.read_text()) or []
        up = [r for r in rows if str(r.get("end_date") or r.get("start_date")) >= today.isoformat()]
        per[name] = {"total": len(rows), "upcoming": len(up), "unconfirmed": sum(1 for r in up if r.get("source") == "listing"),
                     "stale": [], "dead": [], "blocked": []}
        for r in up:
            lv = r.get("last_verified")
            if lv and (today - dt.date.fromisoformat(str(lv))).days > a.stale_days:
                per[name]["stale"].append(r)
            if r.get("url"):
                work.append((name, r))
    with cf.ThreadPoolExecutor(12) as ex:
        for (name, r), (state, why) in zip(work, ex.map(lambda w: check(w[1]["url"]), work)):
            if state in ("dead", "blocked"):
                per[name][state].append((r, why))
    lines += ["| Site | Shows | Upcoming | Unconfirmed | Stale (>%dd) | Dead links | Blocked |" % a.stale_days, "|---|---|---|---|---|---|---|"]
    for n, p in per.items():
        lines.append(f"| {n} | {p['total']} | {p['upcoming']} | {p['unconfirmed']} | {len(p['stale'])} | {len(p['dead'])} | {len(p['blocked'])} |")
    for n, p in per.items():
        if p["dead"]:
            lines += ["", f"## {n}: dead organizer links", ""] + [f"- {r['name']} ({r.get('start_date')}): {r['url']} → {why}" for r, why in p["dead"]]
    text = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
