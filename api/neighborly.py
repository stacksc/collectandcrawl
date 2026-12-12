"""Status of the Neighborly site (a separate project) for the private admin panel.

Server to server, read-only. Neighborly's /api/status is public counts and a build date; nothing about visitors.
Does nothing unless NEIGHBORLY_URL is set. Neighborly is deliberately not part of the crawler list or the public front door.
"""
from __future__ import annotations

import datetime as dt
import json
import urllib.parse
import urllib.request

STALE_DAYS = 30


def fetch_status(base: str, today: dt.date | None = None) -> dict:
    """{'ok': True, 'status': {...}, 'age_days': n, 'due': bool} or {'ok': False, 'error': '...'}."""
    u = urllib.parse.urlparse(base)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"):
        return {"ok": False, "error": "NEIGHBORLY_URL must be https"}
    try:
        req = urllib.request.Request(base.rstrip("/") + "/api/status", headers={"User-Agent": "collectandcrawl-admin/1.0"})
        st = json.loads(urllib.request.urlopen(req, timeout=8).read(200_000))
    except Exception as e:
        return {"ok": False, "error": type(e).__name__}
    try:
        age = ((today or dt.date.today()) - dt.date.fromisoformat(st["built"])).days
    except (KeyError, TypeError, ValueError):
        age = None
    return {"ok": True, "status": st, "age_days": age, "due": age is None or age >= STALE_DAYS}


def reminder_text(r: dict, url: str) -> str:
    st = r.get("status", {})
    return (f"Neighborly's data was last built on {st.get('built', 'an unknown date')} ({r.get('age_days')} days ago, {st.get('orgs', '?')} listings, "
            f"{st.get('verified', 0)} verified by hand).\n\nTime to rebuild: on your laptop run the build in ~/git/neighborly, review the counts, "
            f"then deploy when you are ready. Nothing happens automatically.\n\n{url}")
