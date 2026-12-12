"""Totals from the Volunteer Journal (a separate private app) for the admin panel.

Server to server, read-only, token protected. The journal's /api/summary returns counts and hours only, never entry text.
Does nothing unless JOURNAL_URL and JOURNAL_STATUS_TOKEN are both set.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request


def fetch_summary(base: str, token: str) -> dict:
    """{'ok': True, 'summary': {...}} or {'ok': False, 'error': '...'}."""
    u = urllib.parse.urlparse(base)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1"):
        return {"ok": False, "error": "JOURNAL_URL must be https"}
    try:
        req = urllib.request.Request(base.rstrip("/") + "/api/summary", headers={"User-Agent": "collectandcrawl-admin/1.0", "Authorization": f"Bearer {token}"})
        s = json.loads(urllib.request.urlopen(req, timeout=8).read(50_000))
    except Exception as e:
        return {"ok": False, "error": type(e).__name__}
    keys = ("entries", "hours_total", "entries_this_year", "hours_this_year", "last_entry", "groups")
    return {"ok": True, "summary": {k: s.get(k) for k in keys}}      # only the known totals are passed on
