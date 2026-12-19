"""Collect & Crawl hub: serves the static pages and an optional account API for syncing "My collection".

Privacy by design: we store an email address and the item records a person chooses to sync. Nothing else.
Sign-in is by one-time email link (no passwords). Photos never leave the device. Local-only use needs no account.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import json
import logging
import os
import secrets
import threading
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from contextlib import contextmanager
from pathlib import Path

from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import storage
from . import journal, neighborly

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.getenv("HUB_DB", "/data/hub.db"))
SITE_URL = os.getenv("SITE_URL", "https://collectandcrawl.cloud").rstrip("/")
# A second address for Neighborly's sign-in (for example account.neighborly.help). Only these exact hosts are trusted, so a forged Host header can never change an email link.
ALIAS_HOSTS = {h.strip().lower() for h in os.getenv("ALIAS_HOSTS", "account.neighborly.help").split(",") if h.strip()}
ALIAS_SITE = "neighborly.help"
ALIAS_PATHS = {"/", "/connect", "/auth/verify", "/api/auth/request", "/api/auth/code", "/api/auth/verify", "/api/me", "/api/connect", "/api/auth/logout", "/favicon.svg", "/icon-192.png"}
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
AI_MODEL = os.getenv("AI_MODEL", "claude-haiku-5-5")
AI_PER_USER_DAY = int(os.getenv("AI_PER_USER_DAY", "20"))
AI_TOTAL_DAY = int(os.getenv("AI_TOTAL_DAY", "300"))
JOURNAL_URL = os.getenv("JOURNAL_URL", "").rstrip("/")   # empty (or no token) = the Journal panel is off
JOURNAL_STATUS_TOKEN = os.getenv("JOURNAL_STATUS_TOKEN", "")
NEIGHBORLY_URL = os.getenv("NEIGHBORLY_URL", "").rstrip("/")   # empty = the Neighborly panel and reminder are off
ADMIN_EMAILS = {e.strip().lower() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()}
MAIL_FROM = os.getenv("MAIL_FROM", "Collect & Crawl <login@collectandcrawl.cloud>")
COOKIE = "cc_session"
LINK_TTL = 15 * 60
SESSION_TTL = 180 * 24 * 3600  # "remember me": sliding, renewed on use
SHORT_TTL = 24 * 3600          # shared computer: one day, browser-session cookie
SITES = ["cardcrawl.cloud", "recordcrawl.cloud", "bladecrawl.cloud", "coincrawl.cloud", "comiccrawl.cloud", "hauntings.cloud", "neighborly.help"]
MAX_ITEMS = 3000
FREE_ITEM_CAP = int(os.getenv("FREE_ITEM_CAP", "15"))   # collection items a free account may keep; paid accounts have no cap (only MAX_ITEMS)
PLANS = ("free", "paid")
MAX_ITEM_BYTES = 4000

log = logging.getLogger("hub")
app = FastAPI(title="Collect & Crawl hub", docs_url=None, redoc_url=None, openapi_url=None)
# finder sites call the API with a bearer token (no cookies), so CORS needs no credentials
app.add_middleware(CORSMiddleware, allow_origins=[f"https://{s}" for s in SITES] + [f"https://www.{s}" for s in SITES],
                   allow_methods=["GET", "PUT", "DELETE", "POST"], allow_headers=["Authorization", "Content-Type"], allow_credentials=False)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if host.startswith("www.") and host[4:] == RP_ID:  # passkeys are bound to one origin: always use the bare domain
        return RedirectResponse(SITE_URL + request.url.path + ("?" + request.url.query if request.url.query else ""), status_code=308)
    if host in ALIAS_HOSTS:                            # the Neighborly sign-in address serves the sign-in pages and nothing else
        path = request.url.path
        if path == "/":
            return RedirectResponse(f"https://{ALIAS_SITE}/", status_code=302)
        if path not in ALIAS_PATHS:
            return PlainTextResponse("Not found", status_code=404)
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    resp.headers.setdefault("Permissions-Policy", "camera=(self), geolocation=(self), microphone=()")
    resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    # pages use inline scripts/styles by design; everything else is locked to this origin
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://tile.openstreetmap.org; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    return resp


def now() -> int:
    return int(time.time())


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, created INTEGER NOT NULL, srv INTEGER NOT NULL DEFAULT 0, plan TEXT NOT NULL DEFAULT 'free');
CREATE TABLE IF NOT EXISTS codes (email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, remember INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS links (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL, remember INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS api_tokens (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, site TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS challenges (cid TEXT PRIMARY KEY, challenge BLOB NOT NULL, user_id INTEGER, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS photos (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, id TEXT NOT NULL, size INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (user_id, id));
CREATE TABLE IF NOT EXISTS ai_usage (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, day TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (user_id, day));
CREATE TABLE IF NOT EXISTS profiles (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meetups (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, site TEXT NOT NULL, show_id TEXT NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL, created INTEGER NOT NULL, hidden INTEGER NOT NULL DEFAULT 0, UNIQUE (user_id, site, show_id, kind));
CREATE INDEX IF NOT EXISTS meetups_show ON meetups(site, show_id);
CREATE TABLE IF NOT EXISTS reports (meetup_id INTEGER NOT NULL, reporter INTEGER NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (meetup_id, reporter));
CREATE TABLE IF NOT EXISTS suggestions (id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, source TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, dates TEXT NOT NULL, place TEXT NOT NULL, link TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', contact TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new');
CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER NOT NULL, source TEXT NOT NULL, message TEXT NOT NULL, contact TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS hit_dims (site TEXT NOT NULL, day TEXT NOT NULL, dim TEXT NOT NULL, val TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (site, day, dim, val));
CREATE TABLE IF NOT EXISTS hits (site TEXT NOT NULL, day TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0, uniques INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (site, day));
CREATE TABLE IF NOT EXISTS neighborly_reminders (ran INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS freshness_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, ran INTEGER NOT NULL, report TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reminders (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, enabled INTEGER NOT NULL DEFAULT 0, token TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reminder_log (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key TEXT NOT NULL, sent INTEGER NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE IF NOT EXISTS digest (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, enabled INTEGER NOT NULL DEFAULT 0, token TEXT NOT NULL, last_week TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS prefs (user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stars (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key TEXT NOT NULL, data TEXT NOT NULL, added INTEGER NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE IF NOT EXISTS visits (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, key TEXT NOT NULL, data TEXT NOT NULL, added INTEGER NOT NULL, PRIMARY KEY (user_id, key));
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL, ttl INTEGER NOT NULL DEFAULT 15552000);
CREATE TABLE IF NOT EXISTS nlog (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (user_id, kind, id));
CREATE TABLE IF NOT EXISTS items (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, id TEXT NOT NULL, data TEXT, updated INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0, srv INTEGER NOT NULL, PRIMARY KEY (user_id, id));
CREATE INDEX IF NOT EXISTS items_srv ON items(user_id, srv);
"""


@app.on_event("startup")
def _init() -> None:
    with db() as c:
        c.executescript(SCHEMA)
        for ddl in ("ALTER TABLE links ADD COLUMN remember INTEGER NOT NULL DEFAULT 1", "ALTER TABLE sessions ADD COLUMN ttl INTEGER NOT NULL DEFAULT 15552000", "ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'"):
            try:
                c.execute(ddl)
            except sqlite3.OperationalError:
                pass  # column already there
        c.execute("DELETE FROM api_tokens WHERE expires < ?", (now(),))
        c.execute("DELETE FROM challenges WHERE expires < ?", (now(),))
        c.execute("DELETE FROM meetups WHERE expires < ?", (now(),))
        c.execute("DELETE FROM links WHERE expires < ?", (now(),))
        c.execute("DELETE FROM sessions WHERE expires < ?", (now(),))
    from . import backup
    backup.start(str(DB_PATH))
    threading.Thread(target=_reminder_loop, daemon=True, name="reminders").start()
    threading.Thread(target=_freshness_loop, daemon=True, name="freshness").start()
    threading.Thread(target=_neighborly_loop, daemon=True, name="neighborly").start()


# ───────────── rate limiting (in memory; one machine) ─────────────
_hits: dict[str, deque] = defaultdict(deque)


def limited(key: str, limit: int, per: int) -> bool:
    q, t = _hits[key], time.time()
    while q and q[0] < t - per:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(t)
    return False


def client_ip(req: Request) -> str:
    return req.client.host if req.client else "?"


# ───────────── mail ─────────────
def send_login_email(email: str, link: str, neighborly: bool = False, code: str = "") -> None:
    if not RESEND_API_KEY:
        log.warning("MAIL NOT CONFIGURED; login link for %s: %s%s", email, link, f" code {code}" if code else "")  # dev only
        return
    body = json.dumps({"from": MAIL_FROM, "to": [email], "subject": "Your Neighborly sign-in code" if neighborly else "Your Collect & Crawl sign-in code" if code else "Your Collect & Crawl sign-in link",
                       "text": ((f"Your Neighborly code is {code}\n\nType or paste it into Neighborly to connect. It works once and expires in 15 minutes.\n\nOr open this link on the same device (it also works once):\n\n{link}\n\nNeighborly uses a Collect & Crawl account to keep your saved groups and volunteer shifts on your devices.\n\nIf you didn't ask for this, ignore this email." if neighborly and code else ("Neighborly uses a Collect & Crawl account to keep your saved groups and volunteer shifts on your devices.\n\n" if neighborly else f"Your Collect & Crawl code is {code}\n\nType it into the Collect & Crawl app. It works once and expires in 15 minutes.\n\nOn a computer, " if code else "") + f"{'open' if code else 'Open'} this link to sign in (it works once and expires in 15 minutes):\n\n{link}\n\nIf you didn't ask for this, ignore this email."))}).encode()
    req = urllib.request.Request("https://api.resend.com/emails", data=body, method="POST",
                                 headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json", "User-Agent": "collectandcrawl/1.0"})
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except urllib.error.HTTPError as e:  # never reveal mail failures to the caller
        log.error("email send failed: HTTP %s %s", e.code, e.read()[:300].decode("utf8", "replace"))
    except Exception as e:
        log.error("email send failed: %s", type(e).__name__)


# ───────────── auth ─────────────
class EmailIn(BaseModel):
    email: str = Field(max_length=254)
    remember: bool = True


def valid_email(e: str) -> bool:
    e = e.strip()
    return 3 <= len(e) <= 254 and "@" in e and " " not in e and e.rsplit("@", 1)[1].count(".") >= 1 and not e.startswith("@")


def host_of(req: Request) -> str:
    return (req.headers.get("host") or "").split(":")[0].lower()


def is_alias(req: Request) -> bool:
    return host_of(req) in ALIAS_HOSTS


def base_url(req: Request) -> str:
    """The address this request came in on, but only for hosts we list. Anything else gets the main address."""
    return f"https://{host_of(req)}" if is_alias(req) else SITE_URL


def same_origin(req: Request, sites: bool = False) -> None:
    """Reject cross-site browser requests that change state. sites=True also accepts our own connected sites (for forms with no sign-in)."""
    if req.headers.get("authorization"):
        return  # bearer-token callers are not cookie-driven, so CSRF doesn't apply
    origin = req.headers.get("origin")
    if sites and origin and origin.rstrip("/").removeprefix("https://").removeprefix("www.") in SITES:
        return
    if origin and origin.rstrip("/") != base_url(req) and not origin.startswith("http://localhost") and not origin.startswith("http://testserver"):
        raise HTTPException(403, "Bad origin")


def set_session_cookie(resp: Response, tok: str, ttl: int, remember: bool, secure: bool = False) -> None:
    # no Domain attribute: the cookie belongs to the one address that set it
    resp.set_cookie(COOKIE, tok, max_age=ttl if remember else None, httponly=True, secure=secure or SITE_URL.startswith("https"), samesite="lax", path="/")


# What a site's connection token may touch. Anything else (account, photos, passkeys, sign-out, connecting more sites) needs a real sign-in.
TOKEN_PATHS = {"neighborly.help": ("/api/stars", "/api/visits", "/api/nlog", "/api/disconnect"),
               "*": ("/api/stars", "/api/visits", "/api/prefs", "/api/profile", "/api/meetups", "/api/disconnect")}
MAX_TOKENS_PER_SITE = 5          # one per device: connecting a phone must not sign out the laptop
TOKEN_DAYS = {"neighborly.help": 90, "*": 365}
STRICT_READ = {"neighborly.help"}          # these sites only ever see their own stars and visits; older crawler sites keep today's behaviour


def token_site(req: Request) -> str | None:
    return getattr(req.state, "token_site", None)


def check_site(req: Request, site: str) -> None:
    ts = token_site(req)
    if ts and site.lower().removeprefix("www.") != ts:
        raise HTTPException(403, "This connection can only change its own site's entries.")


def own_row(req: Request, raw: str) -> bool:
    ts = token_site(req)
    return not ts or (json.loads(raw).get("site", "").lower().removeprefix("www.") == ts)



def current_user(req: Request, resp: Response | None = None) -> sqlite3.Row:
    """Cookie session (hub) or bearer token (finder sites). Active sessions are extended when under half their life is left."""
    auth = req.headers.get("authorization", "")
    with db() as c:
        if auth.lower().startswith("bearer "):
            row = c.execute("SELECT u.*, t.site AS token_site, t.token_hash AS token_hash FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.expires>?", (h(auth[7:].strip()), now())).fetchone()
            if not row:
                raise HTTPException(401, "Not signed in")
            allowed = TOKEN_PATHS.get(row["token_site"], TOKEN_PATHS["*"])
            path = req.url.path
            if not any(path == a or path.startswith(a + "/") for a in allowed):
                raise HTTPException(403, "This connection can't do that.")      # a site token is never an account key
            req.state.token_site = row["token_site"]
            req.state.token_hash = row["token_hash"]
            return row
        tok = req.cookies.get(COOKIE)
        if not tok:
            raise HTTPException(401, "Not signed in")
        row = c.execute("SELECT u.*, s.expires AS sx, s.ttl AS ttl FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?", (h(tok), now())).fetchone()
        if row and row["sx"] - now() < row["ttl"] // 2:
            c.execute("UPDATE sessions SET expires=? WHERE token_hash=?", (now() + row["ttl"], h(tok)))
            if resp is not None:
                set_session_cookie(resp, tok, row["ttl"], row["ttl"] > SHORT_TTL)
    if not row:
        raise HTTPException(401, "Not signed in")
    return row


def require_admin(req: Request, resp: Response | None = None) -> sqlite3.Row:
    """Admin only: a browser session on this site (cookie) for an email in ADMIN_EMAILS. Bearer tokens (the crawler sites) never count."""
    if req.headers.get("authorization"):
        raise HTTPException(403, "Not an admin")
    u = current_user(req, resp)
    if u["email"].lower() not in ADMIN_EMAILS:
        raise HTTPException(403, "Not an admin")
    return u


@app.post("/api/auth/request")
def auth_request(body: EmailIn, req: Request):
    same_origin(req)
    email = body.email.strip().lower()
    # always answer the same way so this can't be used to find out who has an account
    if not valid_email(email):
        raise HTTPException(400, "Enter a valid email address")
    if limited("ip:" + client_ip(req), 20, 3600) or limited("em:" + email, 5, 3600):
        raise HTTPException(429, "Too many requests. Try again later.")
    tok = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("INSERT INTO links(token_hash,email,expires,remember) VALUES(?,?,?,?)", (h(tok), email, now() + LINK_TTL, int(body.remember)))
    # Every sign-in email also carries a code: an emailed link opens in Safari, which the apps (Neighborly's and the iOS app) can't receive
    code = f"{secrets.randbelow(10 ** 6):06d}"
    with db() as c:
        c.execute("INSERT INTO codes(email,code_hash,expires,tries,remember) VALUES(?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, expires=excluded.expires, tries=0, remember=excluded.remember",
                  (email, h(email + ":" + code), now() + LINK_TTL, int(body.remember)))
    send_login_email(email, f"{base_url(req)}/auth/verify?token={tok}", neighborly=is_alias(req), code=code)
    return {"ok": True}


class CodeIn(BaseModel):
    email: str = Field(max_length=254)
    code: str = Field(max_length=24)


@app.post("/api/auth/code")
def auth_code(body: CodeIn, req: Request):
    """Finish a sign-in with the code from the email (Neighborly's web view and the iOS app). Five wrong tries cancel the code."""
    same_origin(req)
    email = body.email.strip().lower()
    code = "".join(ch for ch in body.code if ch.isdigit())          # pasting "123 456" or "123-456" works
    if limited("cd:" + client_ip(req), 30, 3600) or limited("cde:" + email, 12, 3600):
        raise HTTPException(429, "Too many tries. Please wait a little and try again.")
    bad = HTTPException(400, "That code is not right or has expired. Check the newest email, or ask for a new code.")
    with db() as c:
        row = c.execute("SELECT * FROM codes WHERE email=? AND expires>?", (email, now())).fetchone()
        if not row or len(code) != 6:
            raise bad
        if not hmac.compare_digest(row["code_hash"], h(email + ":" + code)):
            if row["tries"] + 1 >= 5:
                c.execute("DELETE FROM codes WHERE email=?", (email,))
            else:
                c.execute("UPDATE codes SET tries=tries+1 WHERE email=?", (email,))
            c.commit()
            raise bad
        c.execute("DELETE FROM codes WHERE email=?", (email,))
        c.execute("INSERT OR IGNORE INTO users(email,created) VALUES(?,?)", (email, now()))
        uid = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()["id"]
        sess = secrets.token_urlsafe(32)
        ttl = SESSION_TTL if row["remember"] else SHORT_TTL
        c.execute("INSERT INTO sessions(token_hash,user_id,expires,ttl) VALUES(?,?,?,?)", (h(sess), uid, now() + ttl, ttl))
    resp = JSONResponse({"ok": True})
    set_session_cookie(resp, sess, ttl, bool(row["remember"]), secure=is_alias(req))   # always Secure in production (SITE_URL is https)
    return resp


@app.get("/auth/verify", response_class=HTMLResponse)
def verify_page(req: Request, token: str = ""):
    """Landing page for the emailed link. A button (not the GET itself) consumes the token, so mail scanners that pre-open links can't burn it."""
    safe = "".join(ch for ch in token if ch.isalnum() or ch in "-_")[:80]
    if is_alias(req):
        return HTMLResponse(f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content=noindex><title>Sign in | Neighborly</title>
<body style="font-family:system-ui,sans-serif;background:#faf8f3;color:#14262a;display:grid;place-items:center;min-height:100vh;margin:0"><form method=post action="/api/auth/verify" style="text-align:center;max-width:380px;padding:20px">
<h1 style="margin:0 0 8px;color:#0f5c5c">Neighborly</h1><p style="color:#546468;line-height:1.5">Tap to finish signing in on this device.</p><input type=hidden name=token value="{safe}">
<button style="background:#0f5c5c;color:#fff;border:0;border-radius:12px;padding:13px 24px;font-weight:700;font-size:16px;cursor:pointer;min-height:48px">Sign in</button>
<p style="color:#546468;font-size:14px;margin-top:18px">Neighborly accounts are run by Collect &amp; Crawl.</p></form>""", headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content=noindex>
<title>Sign in | Collect &amp; Crawl</title><style>html{{background:#0b0f17}}</style><body style="font-family:system-ui;background:#0b0f17;color:#f4f4f5;display:grid;place-items:center;min-height:100vh;margin:0">
<form method=post action="/api/auth/verify" style="text-align:center;max-width:340px;padding:20px"><h1 style="margin:0 0 8px">Collect <span style="color:#fbbf24">&amp;</span> Crawl</h1>
<p style="color:#a1a1aa">Tap to finish signing in on this device.</p><input type=hidden name=token value="{safe}">
<button style="background:#fbbf24;color:#1a1005;border:0;border-radius:10px;padding:12px 22px;font-weight:700;font-size:16px;cursor:pointer">Sign in</button></form>""",
                        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@app.post("/api/auth/verify")
async def verify(req: Request):
    form = await req.form()
    tok = str(form.get("token", ""))
    if limited("v:" + client_ip(req), 30, 3600):
        raise HTTPException(429, "Too many attempts")
    with db() as c:
        row = c.execute("SELECT * FROM links WHERE token_hash=? AND expires>?", (h(tok), now())).fetchone()
        if not row:
            return HTMLResponse("<meta charset=utf-8><body style='font-family:system-ui;background:#0b0f17;color:#f4f4f5;padding:40px'>That link has expired or was already used. <a style='color:#fbbf24' href='/collection.html'>Request a new one</a>.", status_code=400)
        c.execute("DELETE FROM links WHERE token_hash=?", (h(tok),))
        c.execute("INSERT OR IGNORE INTO users(email,created) VALUES(?,?)", (row["email"], now()))
        uid = c.execute("SELECT id FROM users WHERE email=?", (row["email"],)).fetchone()["id"]
        sess = secrets.token_urlsafe(32)
        ttl = SESSION_TTL if row["remember"] else SHORT_TTL
        c.execute("INSERT INTO sessions(token_hash,user_id,expires,ttl) VALUES(?,?,?,?)", (h(sess), uid, now() + ttl, ttl))
    resp = RedirectResponse(f"/connect?site={ALIAS_SITE}" if is_alias(req) else "/collection.html?signedin=1", status_code=303)
    set_session_cookie(resp, sess, ttl, bool(row["remember"]), secure=is_alias(req))
    return resp


def item_cap(u) -> int | None:
    """Collection items this account may keep. None = no cap beyond MAX_ITEMS (paid)."""
    return None if u["plan"] == "paid" else FREE_ITEM_CAP


def item_count(c, uid: int) -> int:
    """Live collection items. Show logs (ids starting log_) share the table but are not collection items."""
    return c.execute("SELECT COUNT(*) n FROM items WHERE user_id=? AND deleted=0 AND id NOT LIKE 'log\\_%' ESCAPE '\\'", (uid,)).fetchone()["n"]


UPGRADE_MSG = "Free accounts keep up to {cap} items. Upgrade to add more."


@app.get("/api/me")
def me(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        count = item_count(c, u["id"])
    return {"email": u["email"], "ai": bool(ANTHROPIC_API_KEY), "admin": u["email"].lower() in ADMIN_EMAILS,
            "plan": u["plan"], "cap": item_cap(u), "count": count}


@app.post("/api/auth/logout-all")
def logout_all(req: Request, resp: Response):
    """Sign out of every device and disconnect every finder site."""
    same_origin(req)
    u = current_user(req)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))
        c.execute("DELETE FROM api_tokens WHERE user_id=?", (u["id"],))
    resp.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.post("/api/auth/logout")
def logout(req: Request, resp: Response):
    same_origin(req)
    tok = req.cookies.get(COOKIE)
    if tok:
        with db() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (h(tok),))
    resp.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@app.delete("/api/account")
def delete_account(req: Request, resp: Response):
    same_origin(req)
    u = current_user(req)
    try:
        storage.delete_prefix(f"photos/{u['id']}/")
    except Exception:
        log.error("photo cleanup failed for a deleted account")
    with db() as c:
        c.execute("DELETE FROM users WHERE id=?", (u["id"],))  # cascades to sessions, items, photos
    resp.delete_cookie(COOKIE, path="/")
    return {"ok": True}


# ───────────── finder-site connection, saved settings, starred shows ─────────────
class ConnectIn(BaseModel):
    site: str


@app.post("/api/connect")
def connect(body: ConnectIn, req: Request):
    """Called from the hub while signed in: mints a bearer token for one finder site, which the site keeps in its own storage."""
    same_origin(req)
    u = current_user(req)
    site = body.site.lower().removeprefix("www.")
    if site not in SITES:
        raise HTTPException(400, "Unknown site")
    if is_alias(req) and site != ALIAS_SITE:
        raise HTTPException(403, "This address only connects Neighborly.")
    tok = secrets.token_urlsafe(32)
    with db() as c:
        # Keep the newest few tokens for this site (one per device) so connecting a second device does not sign out the first.
        c.execute("DELETE FROM api_tokens WHERE user_id=? AND site=? AND token_hash NOT IN (SELECT token_hash FROM api_tokens WHERE user_id=? AND site=? ORDER BY created DESC, rowid DESC LIMIT ?)",
                  (u["id"], site, u["id"], site, MAX_TOKENS_PER_SITE - 1))
        c.execute("INSERT INTO api_tokens(token_hash,user_id,site,created,expires) VALUES(?,?,?,?,?)", (h(tok), u["id"], site, now(), now() + TOKEN_DAYS.get(site, TOKEN_DAYS["*"]) * 86400))
    return {"token": tok, "return_to": f"https://{site}/#cc_token={tok}"}


@app.post("/api/disconnect")
def disconnect(req: Request):
    """A connected site ends its own connection (its token stops working here, not just in the site's storage)."""
    u = current_user(req)
    with db() as c:
        c.execute("DELETE FROM api_tokens WHERE token_hash=?", (getattr(req.state, "token_hash", ""),))
    return {"ok": True}


@app.delete("/api/connections/{site}")
def disconnect_site(site: str, req: Request):
    """Signed in on the hub: end one site's connection."""
    same_origin(req)
    u = current_user(req)
    if token_site(req):
        raise HTTPException(403, "Sign in on the hub to do that.")
    with db() as c:
        c.execute("DELETE FROM api_tokens WHERE user_id=? AND site=?", (u["id"], site.lower().removeprefix("www.")))
    return {"ok": True}


@app.get("/api/connections")
def connections(req: Request):
    u = current_user(req)
    with db() as c:
        return {"sites": [r["site"] for r in c.execute("SELECT site FROM api_tokens WHERE user_id=? AND expires>?", (u["id"], now()))]}


class PrefsIn(BaseModel):
    zip: str | None = Field(default=None, pattern=r"^\d{5}$")
    radius: int | None = Field(default=None, ge=1, le=1000)
    mode: str | None = Field(default=None, pattern=r"^(buyer|seller)$")


@app.get("/api/prefs")
def get_prefs(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        r = c.execute("SELECT data FROM prefs WHERE user_id=?", (u["id"],)).fetchone()
    return {"zip": None, "radius": None, "mode": None, **(json.loads(r["data"]) if r else {})}


@app.put("/api/prefs")
def put_prefs(body: PrefsIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        cur = c.execute("SELECT data FROM prefs WHERE user_id=?", (u["id"],)).fetchone()
        merged = {**(json.loads(cur["data"]) if cur else {}), **body.model_dump(exclude_unset=True)}  # a partial update keeps the other fields
        c.execute("INSERT INTO prefs(user_id,data) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data", (u["id"], json.dumps(merged)))
    return merged


class StarIn(BaseModel):
    site: str
    name: str = Field(max_length=160)
    date: str = Field(default="", max_length=40)
    place: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=300, pattern=r"^(https://[^\s]*)?$")


KEY_RE = r"^[A-Za-z0-9._:-]{1,80}$"
MAX_STARS = 500


@app.get("/api/stars")
def get_stars(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        rows = c.execute("SELECT key, data, added FROM stars WHERE user_id=? ORDER BY added DESC", (u["id"],)).fetchall()
    if token_site(req) in STRICT_READ:
        rows = [r for r in rows if own_row(req, r["data"])]
    return {"stars": [dict(json.loads(r["data"]), key=r["key"], added=r["added"]) for r in rows]}


@app.put("/api/stars/{key}")
def put_star(key: str, body: StarIn, req: Request, resp: Response):
    import re
    same_origin(req)
    u = current_user(req, resp)
    if not re.match(KEY_RE, key) or body.site not in SITES:
        raise HTTPException(400, "Bad key or site")
    check_site(req, body.site)
    with db() as c:
        old = c.execute("SELECT data FROM stars WHERE user_id=? AND key=?", (u["id"], key)).fetchone()
        if old and not own_row(req, old["data"]):
            raise HTTPException(403, "That entry belongs to another site.")
        n = c.execute("SELECT COUNT(*) n FROM stars WHERE user_id=?", (u["id"],)).fetchone()["n"]
        have = c.execute("SELECT 1 FROM stars WHERE user_id=? AND key=?", (u["id"], key)).fetchone()
        if not have and n >= MAX_STARS:
            raise HTTPException(413, "Star limit reached")
        c.execute("INSERT INTO stars(user_id,key,data,added) VALUES(?,?,?,?) ON CONFLICT(user_id,key) DO UPDATE SET data=excluded.data",
                  (u["id"], key, json.dumps(body.model_dump()), now()))
    return {"ok": True}


@app.delete("/api/stars/{key}")
def del_star(key: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        old = c.execute("SELECT data FROM stars WHERE user_id=? AND key=?", (u["id"], key)).fetchone()
        if old and not own_row(req, old["data"]):
            raise HTTPException(403, "That entry belongs to another site.")
        c.execute("DELETE FROM stars WHERE user_id=? AND key=?", (u["id"], key))
    return {"ok": True}


# ───────────── My crawls: a private journal of places you have been ─────────────
MAX_VISITS = 2000


class VisitIn(BaseModel):
    site: str
    name: str = Field(max_length=160)
    place: str = Field(default="", max_length=120)
    url: str = Field(default="", max_length=300, pattern=r"^(https://[^\s]*)?$")
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    visited: str = Field(default="", pattern=r"^(\d{4}-\d{2}-\d{2})?$")
    rating: int = Field(default=0, ge=0, le=5)
    note: str = Field(default="", max_length=1000)


@app.get("/api/visits")
def get_visits(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        rows = c.execute("SELECT key, data, added FROM visits WHERE user_id=?", (u["id"],)).fetchall()
    if token_site(req) in STRICT_READ:
        rows = [r for r in rows if own_row(req, r["data"])]
    out = [dict(json.loads(r["data"]), key=r["key"], added=r["added"]) for r in rows]
    out.sort(key=lambda v: (v.get("visited") or "", v["added"]), reverse=True)
    return {"visits": out}


@app.put("/api/visits/{key}")
def put_visit(key: str, body: VisitIn, req: Request, resp: Response):
    """Add or update a visit. A call that leaves out the rating, note or date keeps what is already saved."""
    import re
    same_origin(req)
    u = current_user(req, resp)
    if not re.match(KEY_RE, key) or body.site not in SITES:
        raise HTTPException(400, "Bad key or site")
    check_site(req, body.site)
    new = body.model_dump()
    with db() as c:
        cur = c.execute("SELECT data FROM visits WHERE user_id=? AND key=?", (u["id"], key)).fetchone()
        if cur and not own_row(req, cur["data"]):
            raise HTTPException(403, "That entry belongs to another site.")
        if cur:
            old = json.loads(cur["data"])
            for f in ("visited", "rating", "note", "lat", "lon"):
                if f not in body.model_fields_set:
                    new[f] = old.get(f, new[f])
        elif not new["visited"]:
            new["visited"] = time.strftime("%Y-%m-%d", time.gmtime())
            n = c.execute("SELECT COUNT(*) n FROM visits WHERE user_id=?", (u["id"],)).fetchone()["n"]
            if n >= MAX_VISITS:
                raise HTTPException(413, "Visit limit reached")
        elif c.execute("SELECT COUNT(*) n FROM visits WHERE user_id=?", (u["id"],)).fetchone()["n"] >= MAX_VISITS:
            raise HTTPException(413, "Visit limit reached")
        c.execute("INSERT INTO visits(user_id,key,data,added) VALUES(?,?,?,?) ON CONFLICT(user_id,key) DO UPDATE SET data=excluded.data",
                  (u["id"], key, json.dumps(new), now()))
    return {"ok": True}


@app.delete("/api/visits/{key}")
def del_visit(key: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        old = c.execute("SELECT data FROM visits WHERE user_id=? AND key=?", (u["id"], key)).fetchone()
        if old and not own_row(req, old["data"]):
            raise HTTPException(403, "That entry belongs to another site.")
        c.execute("DELETE FROM visits WHERE user_id=? AND key=?", (u["id"], key))
    return {"ok": True}


# ───────────── Neighborly log: shifts, scheduled shifts (plans) and gifts, kept so another device can show them ─────────────
# Receipt photos are never sent. Help visits are never sent. Only Neighborly's token (or a signed-in session) reaches these.
NLOG_KINDS = {"plan": 500, "gift": 3000, "shift": 3000}
NLOG_MAX_BYTES = 4000


class NLogIn(BaseModel):
    data: dict


@app.get("/api/nlog")
def get_nlog(req: Request, resp: Response):
    u = current_user(req, resp)
    out = {"plans": [], "gifts": [], "shifts": [], "gone": []}            # gone: ids deleted on some device, so the others drop them too
    with db() as c:
        for r in c.execute("SELECT kind, id, data, deleted FROM nlog WHERE user_id=?", (u["id"],)):
            if r["deleted"]:
                out["gone"].append({"kind": r["kind"], "id": r["id"]})
            else:
                out[r["kind"] + "s"].append(dict(json.loads(r["data"]), id=r["id"]))
    return out


@app.put("/api/nlog/{kind}/{id}")
def put_nlog(kind: str, id: str, body: NLogIn, req: Request, resp: Response):
    import re
    same_origin(req)
    u = current_user(req, resp)
    if kind not in NLOG_KINDS or not re.match(KEY_RE, id):
        raise HTTPException(400, "Bad kind or id")
    data = {k: v for k, v in body.data.items() if k != "photos" and k != "id"}      # receipt photos never leave the device
    raw = json.dumps(data)
    if len(raw) > NLOG_MAX_BYTES:
        raise HTTPException(413, "Entry too large")
    with db() as c:
        have = c.execute("SELECT deleted FROM nlog WHERE user_id=? AND kind=? AND id=?", (u["id"], kind, id)).fetchone()
        if have and have["deleted"]:
            raise HTTPException(409, "Deleted on another device")                    # a stale device cannot bring a deleted entry back
        if not have and c.execute("SELECT COUNT(*) n FROM nlog WHERE user_id=? AND kind=? AND deleted=0", (u["id"], kind)).fetchone()["n"] >= NLOG_KINDS[kind]:
            raise HTTPException(413, "Limit reached")
        c.execute("INSERT INTO nlog(user_id,kind,id,data,updated) VALUES(?,?,?,?,?) ON CONFLICT(user_id,kind,id) DO UPDATE SET data=excluded.data, updated=excluded.updated",
                  (u["id"], kind, id, raw, now()))
    return {"ok": True}


@app.delete("/api/nlog/{kind}/{id}")
def del_nlog(kind: str, id: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    import re
    if kind not in NLOG_KINDS or not re.match(KEY_RE, id):
        raise HTTPException(400, "Bad kind or id")
    with db() as c:
        c.execute("DELETE FROM nlog WHERE user_id=? AND deleted=1 AND updated<?", (u["id"], now() - 90 * 86400))
        c.execute("INSERT INTO nlog(user_id,kind,id,data,updated,deleted) VALUES(?,?,?,'{}',?,1) ON CONFLICT(user_id,kind,id) DO UPDATE SET data='{}', updated=excluded.updated, deleted=1",
                  (u["id"], kind, id, now()))
    return {"ok": True}


@app.get("/api/crawl-find")
def crawl_find(req: Request, site: str, zip: str = "", radius: int = 50, q: str = ""):
    """Places near a ZIP on one crawler that you might have been to: shows from the last 60 days through this week, or hauntings."""
    import datetime as dt
    from urllib.parse import urlencode
    if site not in SITES:
        raise HTTPException(400, "Pick a crawler")
    if limited("cf:" + client_ip(req), 90, 3600):
        raise HTTPException(429, "Slow down a little")
    if not re.fullmatch(r"\d{5}", zip or ""):
        raise HTTPException(400, "Enter a 5-digit ZIP")
    radius = max(10, min(int(radius), 500))
    q = (q or "").strip()[:60]
    args = {"near": zip, "radius": radius, "limit": 40}
    if site != "hauntings.cloud":
        today = dt.datetime.now(dt.timezone.utc).date()
        args.update({"when": "all", "date_from": (today - dt.timedelta(days=60)).isoformat(), "date_to": (today + dt.timedelta(days=7)).isoformat(), "sort": "date"})
    if q:
        args["q"] = q
    try:
        with urllib.request.urlopen(urllib.request.Request(f"https://{site}/api/search?{urlencode(args)}", headers={"User-Agent": "collectandcrawl-find/1.0"}), timeout=15) as r:
            d = json.load(r)
    except Exception as e:
        log.error("crawl-find %s failed: %s", site, type(e).__name__)
        raise HTTPException(502, "That site didn't answer. Try again in a moment.")
    path = "place" if site == "hauntings.cloud" else "show"
    items = [{"site": site, "id": h["id"], "name": h["name"], "start_date": h.get("start_date") or "", "end_date": h.get("end_date") or h.get("start_date") or "",
              "place": ", ".join(x for x in (h.get("city"), h.get("state_abbrev")) if x), "lat": h.get("lat"), "lon": h.get("lon"), "distance_mi": h.get("distance_mi"),
              "url": f"https://{site}/{path}/{h['id']}"} for h in d.get("hits", [])]
    return {"items": items, "total": d.get("total", len(items)), "center": d.get("center")}


# ───────────── passkeys (WebAuthn): sign in with Face ID / Touch ID / a security key ─────────────
RP_ID = SITE_URL.split("://", 1)[1].split("/")[0].split(":")[0]


def new_challenge(c, user_id: int | None) -> tuple[str, bytes]:
    cid, ch = secrets.token_urlsafe(24), secrets.token_bytes(32)
    c.execute("INSERT INTO challenges(cid,challenge,user_id,expires) VALUES(?,?,?,?)", (cid, ch, user_id, now() + 300))
    return cid, ch


def take_challenge(c, cid: str, user_id: int | None) -> bytes:
    row = c.execute("SELECT * FROM challenges WHERE cid=? AND expires>?", (cid, now())).fetchone()
    c.execute("DELETE FROM challenges WHERE cid=?", (cid,))  # single use
    if not row or row["user_id"] != user_id:
        raise HTTPException(400, "That request expired. Try again.")
    return row["challenge"]


@app.post("/api/passkey/register/options")
def pk_reg_options(req: Request, resp: Response):
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement
    from webauthn.helpers import base64url_to_bytes
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        if c.execute("SELECT COUNT(*) n FROM passkeys WHERE user_id=?", (u["id"],)).fetchone()["n"] >= 10:
            raise HTTPException(400, "You already have 10 passkeys. Remove one first.")
        have = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(r["id"])) for r in c.execute("SELECT id FROM passkeys WHERE user_id=?", (u["id"],))]
        cid, ch = new_challenge(c, u["id"])
    opts = generate_registration_options(rp_id=RP_ID, rp_name="Collect & Crawl", user_id=str(u["id"]).encode(), user_name=u["email"], challenge=ch, exclude_credentials=have,
                                         authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.PREFERRED))
    return {"cid": cid, "options": json.loads(options_to_json(opts))}


class PkRegIn(BaseModel):
    cid: str
    credential: dict
    name: str = Field(default="Passkey", max_length=40)


@app.post("/api/passkey/register/verify")
def pk_reg_verify(body: PkRegIn, req: Request, resp: Response):
    from webauthn import verify_registration_response
    from webauthn.helpers import bytes_to_base64url
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        ch = take_challenge(c, body.cid, u["id"])
        try:
            v = verify_registration_response(credential=body.credential, expected_challenge=ch, expected_rp_id=RP_ID, expected_origin=SITE_URL)
        except Exception as e:
            print("passkey register failed:", repr(e), flush=True)
            raise HTTPException(400, "Couldn't verify that passkey.")
        c.execute("INSERT OR REPLACE INTO passkeys(id,user_id,public_key,sign_count,name,created) VALUES(?,?,?,?,?,?)",
                  (bytes_to_base64url(v.credential_id), u["id"], v.credential_public_key, v.sign_count, body.name.strip() or "Passkey", now()))
    return {"ok": True}


@app.post("/api/passkey/login/options")
def pk_login_options(req: Request):
    from webauthn import generate_authentication_options, options_to_json
    if limited("pko:" + client_ip(req), 60, 3600):
        raise HTTPException(429, "Too many attempts")
    with db() as c:
        cid, ch = new_challenge(c, None)
    return {"cid": cid, "options": json.loads(options_to_json(generate_authentication_options(rp_id=RP_ID, challenge=ch)))}


class PkLoginIn(BaseModel):
    cid: str
    credential: dict
    remember: bool = True


@app.post("/api/passkey/login/verify")
def pk_login_verify(body: PkLoginIn, req: Request, resp: Response):
    from webauthn import verify_authentication_response
    if limited("pkv:" + client_ip(req), 30, 3600):
        raise HTTPException(429, "Too many attempts")
    same_origin(req)
    cred_id = str(body.credential.get("id", ""))
    with db() as c:
        ch = take_challenge(c, body.cid, None)
        pk = c.execute("SELECT * FROM passkeys WHERE id=?", (cred_id,)).fetchone()
        if not pk:
            raise HTTPException(400, "That passkey isn't registered here.")
        try:
            v = verify_authentication_response(credential=body.credential, expected_challenge=ch, expected_rp_id=RP_ID, expected_origin=SITE_URL,
                                               credential_public_key=bytes(pk["public_key"]), credential_current_sign_count=pk["sign_count"])
        except Exception as e:
            print("passkey login failed:", repr(e), flush=True)
            raise HTTPException(400, "Couldn't verify that passkey.")
        c.execute("UPDATE passkeys SET sign_count=? WHERE id=?", (v.new_sign_count, cred_id))
        sess, ttl = secrets.token_urlsafe(32), (SESSION_TTL if body.remember else SHORT_TTL)
        c.execute("INSERT INTO sessions(token_hash,user_id,expires,ttl) VALUES(?,?,?,?)", (h(sess), pk["user_id"], now() + ttl, ttl))
        email = c.execute("SELECT email FROM users WHERE id=?", (pk["user_id"],)).fetchone()["email"]
    set_session_cookie(resp, sess, ttl, body.remember)
    return {"email": email}


@app.get("/api/passkeys")
def pk_list(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        return {"passkeys": [dict(r) for r in c.execute("SELECT id, name, created FROM passkeys WHERE user_id=? ORDER BY created", (u["id"],))]}


@app.delete("/api/passkeys/{pid}")
def pk_delete(pid: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        c.execute("DELETE FROM passkeys WHERE id=? AND user_id=?", (pid, u["id"]))
    return {"ok": True}


# ───────────── photos (one shrunk JPEG each; owner-only) ─────────────
PID_RE = r"^[A-Za-z0-9_-]{1,40}$"
MAX_PHOTO = 1_500_000
MAX_PHOTOS = 2000
MAX_BYTES = 500_000_000


@app.put("/api/photos/{pid}")
async def put_photo(pid: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if not re.match(PID_RE, pid):
        raise HTTPException(400, "Bad id")
    if int(req.headers.get("content-length") or 0) > MAX_PHOTO:
        raise HTTPException(413, "Photo too large")
    if limited("ph:%d" % u["id"], 1200, 3600):
        raise HTTPException(429, "Too many uploads. Try again later.")
    data = await req.body()
    if len(data) > MAX_PHOTO:
        raise HTTPException(413, "Photo too large")
    if data[:3] != b"\xff\xd8\xff":
        raise HTTPException(400, "Photos must be JPEG")
    with db() as c:
        have = c.execute("SELECT size FROM photos WHERE user_id=? AND id=?", (u["id"], pid)).fetchone()
        n, total = c.execute("SELECT COUNT(*), COALESCE(SUM(size),0) FROM photos WHERE user_id=?", (u["id"],)).fetchone()
        if not have and (n >= MAX_PHOTOS or total + len(data) > MAX_BYTES):
            raise HTTPException(413, "Photo storage limit reached")
        storage.put(f"photos/{u['id']}/{pid}", data)
        c.execute("INSERT INTO photos(user_id,id,size,created) VALUES(?,?,?,?) ON CONFLICT(user_id,id) DO UPDATE SET size=excluded.size", (u["id"], pid, len(data), now()))
    return {"ok": True}


@app.get("/api/photos/{pid}")
def get_photo(pid: str, req: Request, resp: Response):
    u = current_user(req, resp)
    if not re.match(PID_RE, pid):
        raise HTTPException(400, "Bad id")
    with db() as c:
        if not c.execute("SELECT 1 FROM photos WHERE user_id=? AND id=?", (u["id"], pid)).fetchone():
            raise HTTPException(404, "No such photo")
    data = storage.get(f"photos/{u['id']}/{pid}")
    if data is None:
        raise HTTPException(404, "No such photo")
    return Response(data, media_type="image/jpeg", headers={"Cache-Control": "private, max-age=86400", "Content-Disposition": "inline"})


@app.delete("/api/photos/{pid}")
def delete_photo(pid: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if not re.match(PID_RE, pid):
        raise HTTPException(400, "Bad id")
    with db() as c:
        if c.execute("DELETE FROM photos WHERE user_id=? AND id=?", (u["id"], pid)).rowcount:
            try:
                storage.delete(f"photos/{u['id']}/{pid}")
            except Exception:
                log.error("photo delete failed")
    return {"ok": True}


# ───────────── "identify from photo" (opt-in; the photo is sent to Anthropic's API and not stored) ─────────────
AI_SYSTEM = ("You help a hobbyist catalogue collectibles from one photo. Reply with ONLY a JSON object with these keys: "
             '"name" (short title, e.g. "1986 Fleer Michael Jordan #57 rookie card"), "detail" (set, maker, artist, year, mint mark, or similar), '
             '"hobby" (one of: cards, records, coins, knives, comics, minerals, hauntings, other), "cond" (a grade or condition only if clearly visible, e.g. a slab label; otherwise ""), '
             '"notes" (one short sentence of what to double-check), "confidence" ("high", "medium" or "low"). Never guess a price. If you cannot tell, use low confidence and say what is visible.')


@app.post("/api/identify")
async def identify(req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if not ANTHROPIC_API_KEY:
        raise HTTPException(503, "Photo identification isn't switched on yet.")
    data = await req.body()
    if len(data) > MAX_PHOTO or data[:3] != b"\xff\xd8\xff":
        raise HTTPException(400, "Send one JPEG under 1.5 MB.")
    day = time.strftime("%Y-%m-%d", time.gmtime())
    with db() as c:
        used = (c.execute("SELECT n FROM ai_usage WHERE user_id=? AND day=?", (u["id"], day)).fetchone() or {"n": 0})["n"]
        total = c.execute("SELECT COALESCE(SUM(n),0) t FROM ai_usage WHERE day=?", (day,)).fetchone()["t"]
        if used >= AI_PER_USER_DAY:
            raise HTTPException(429, f"Daily limit reached ({AI_PER_USER_DAY} photos). Try again tomorrow.")
        if total >= AI_TOTAL_DAY:
            raise HTTPException(429, "Photo identification is busy today. Try again tomorrow.")
        c.execute("INSERT INTO ai_usage(user_id,day,n) VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET n=n+1", (u["id"], day))
    import base64
    body = json.dumps({"model": AI_MODEL, "max_tokens": 400, "system": AI_SYSTEM, "messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": base64.b64encode(data).decode()}},
        {"type": "text", "text": "Identify this item for my collection list."}]}]}).encode()
    r = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, method="POST", headers={
        "x-api-key": ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01", "content-type": "application/json", "User-Agent": "collectandcrawl/1.0"})
    try:
        out = json.loads(urllib.request.urlopen(r, timeout=40).read())
        text = "".join(b.get("text", "") for b in out.get("content", []) if b.get("type") == "text")
        guess = json.loads(text[text.index("{"): text.rindex("}") + 1])
    except Exception as e:
        log.error("identify failed: %s", type(e).__name__)
        raise HTTPException(502, "Couldn't identify that photo. You can still fill it in by hand.")
    hobbies = {"cards", "records", "coins", "knives", "comics", "minerals", "hauntings", "other"}
    clean = lambda k, n: str(guess.get(k, ""))[:n].strip()
    return {"name": clean("name", 120), "detail": clean("detail", 120), "cond": clean("cond", 40), "notes": clean("notes", 200),
            "hobby": guess.get("hobby") if guess.get("hobby") in hobbies else "other", "confidence": guess.get("confidence") if guess.get("confidence") in ("high", "medium", "low") else "low",
            "remaining": max(0, AI_PER_USER_DAY - used - 1)}


# ───────────── visitor counts reported by the crawler sites (daily totals only; no IPs or ids ever reach the hub) ─────────────
HIT_KEY = os.getenv("HIT_KEY", "")
HIT_KEY_NEIGHBORLY = os.getenv("HIT_KEY_NEIGHBORLY", "")
HIT_SITES = {"neighborly", "collectandcrawl", "cardcrawl", "recordcrawl", "bladecrawl", "coincrawl", "comiccrawl", "hauntings"}


class HitsIn(BaseModel):
    site: str
    day: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    views: int = Field(ge=0, le=1_000_000)
    uniques: int = Field(ge=0, le=1_000_000)
    dims: dict[str, dict[str, int]] = {}


HIT_DIMS = {"visitor", "screen", "device", "browser", "os", "source", "country", "hour", "weekday", "page", "filtered"}


def _store_hits(site: str, day: str, views: int, uniques: int, dims: dict | None = None) -> None:
    with db() as c:
        c.execute("INSERT INTO hits(site,day,views,uniques) VALUES(?,?,?,?) ON CONFLICT(site,day) DO UPDATE SET views=views+excluded.views, uniques=uniques+excluded.uniques",
                  (site, day, views, uniques))
        for dim, vals in (dims or {}).items():
            if dim not in HIT_DIMS:
                continue
            for val, n in list(vals.items())[:60]:
                c.execute("INSERT INTO hit_dims(site,day,dim,val,n) VALUES(?,?,?,?,?) ON CONFLICT(site,day,dim,val) DO UPDATE SET n=n+excluded.n",
                          (site, day, dim, str(val)[:60], max(0, min(int(n), 1_000_000))))
        c.execute("DELETE FROM hit_dims WHERE day < date('now','-400 days')")


@app.post("/api/hits", include_in_schema=False)
def post_hits(body: HitsIn, req: Request):
    import hmac
    # Neighborly reports with its own key, which can write only its own counts; the shared key cannot write them.
    key = HIT_KEY_NEIGHBORLY if body.site == "neighborly" else HIT_KEY
    if not key or not hmac.compare_digest(req.headers.get("x-hit-key", ""), key):
        raise HTTPException(403, "No")
    if body.site not in HIT_SITES:
        raise HTTPException(400, "Unknown site")
    _store_hits(body.site, body.day, body.views, body.uniques, body.dims)
    with db() as c:
        c.execute("DELETE FROM hits WHERE day < date('now','-400 days')")
    return {"ok": True}


@app.get("/api/admin/hits")
def admin_hits(req: Request, resp: Response):
    require_admin(req, resp)
    with db() as c:
        rows = c.execute("SELECT site, day, views, uniques FROM hits WHERE day >= date('now','-29 days') ORDER BY day").fetchall()
        dr = c.execute("SELECT site, dim, val, SUM(n) n FROM hit_dims WHERE day >= date('now','-29 days') GROUP BY site, dim, val").fetchall()
    sites: dict = {}
    for r in rows:
        sites.setdefault(r["site"], []).append({"day": r["day"], "views": r["views"], "uniques": r["uniques"]})
    dims: dict = {}
    for r in dr:
        for key in (r["site"], "all"):
            dims.setdefault(key, {}).setdefault(r["dim"], {})
            dims[key][r["dim"]][r["val"]] = dims[key][r["dim"]].get(r["val"], 0) + r["n"]
    return {"sites": sites, "on": bool(HIT_KEY), "dims": {k: {d: sorted(v.items(), key=lambda x: -x[1])[:30] for d, v in ds.items()} for k, ds in dims.items()}}


# ───────────── owner dashboard: totals only, never individual emails or items ─────────────
@app.get("/api/admin/stats")
def admin_stats(req: Request, resp: Response):
    require_admin(req, resp)
    day = lambda ts: time.strftime("%Y-%m-%d", time.gmtime(ts))
    with db() as c:
        one = lambda q, *a: c.execute(q, a).fetchone()[0]
        signups = {r["d"]: r["n"] for r in c.execute("SELECT strftime('%Y-%m-%d', created, 'unixepoch') d, COUNT(*) n FROM users WHERE created>? GROUP BY d", (now() - 30 * 86400,))}
        ai = {r["day"]: r["t"] for r in c.execute("SELECT day, SUM(n) t FROM ai_usage WHERE day>=? GROUP BY day", (day(now() - 13 * 86400),))}
        out = {
            "users": one("SELECT COUNT(*) FROM users"), "new_7d": one("SELECT COUNT(*) FROM users WHERE created>?", now() - 7 * 86400),
            "active_sessions": one("SELECT COUNT(DISTINCT user_id) FROM sessions WHERE expires>?", now()),
            "with_items": one("SELECT COUNT(DISTINCT user_id) FROM items WHERE deleted=0"), "items": one("SELECT COUNT(*) FROM items WHERE deleted=0"),
            "photos": one("SELECT COUNT(*) FROM photos"), "photo_mb": round(one("SELECT COALESCE(SUM(size),0) FROM photos") / 1e6, 1),
            "passkey_users": one("SELECT COUNT(DISTINCT user_id) FROM passkeys"), "meetups": one("SELECT COUNT(*) FROM meetups WHERE expires>?", now()), "reminders": one("SELECT COUNT(*) FROM reminders WHERE enabled=1"), "reported": one("SELECT COUNT(*) FROM meetups WHERE hidden=1"), "stars": one("SELECT COUNT(*) FROM stars"), "paid_users": one("SELECT COUNT(*) FROM users WHERE plan='paid'"),
            "connected": {r["site"]: r["n"] for r in c.execute("SELECT site, COUNT(*) n FROM api_tokens WHERE expires>? GROUP BY site", (now(),))},
            "signups": [{"day": day(now() - i * 86400), "n": signups.get(day(now() - i * 86400), 0)} for i in range(29, -1, -1)],
            "ai": [{"day": day(now() - i * 86400), "n": ai.get(day(now() - i * 86400), 0)} for i in range(13, -1, -1)],
            "ai_on": bool(ANTHROPIC_API_KEY), "mail_on": bool(RESEND_API_KEY), "db_mb": round(DB_PATH.stat().st_size / 1e6, 2) if DB_PATH.exists() else 0,
        }
    try:
        from . import backup
        out["last_backup"] = backup.last_backup()
    except Exception:
        out["last_backup"] = None
    return out


class PlanIn(BaseModel):
    email: str = Field(max_length=200)
    plan: str


@app.post("/api/admin/plan")
def admin_set_plan(body: PlanIn, req: Request, resp: Response):
    """Set a user's plan by hand. Admin browser session only: site tokens are refused by require_admin and no other route takes a plan."""
    same_origin(req)
    require_admin(req, resp)
    if body.plan not in PLANS:
        raise HTTPException(400, "Plan must be free or paid")
    with db() as c:
        if not c.execute("UPDATE users SET plan=? WHERE email=?", (body.plan, body.email.strip().lower())).rowcount:
            raise HTTPException(404, "No account with that email")
    return {"ok": True, "plan": body.plan}


# ───────────── show meetups: "going" and "bringing for trade" (no messaging, no links, anonymous display names) ─────────────
NAME_RE = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{1,23}$"
BAD_TEXT = re.compile(r"(https?:|www\.|\.com\b|\.net\b|\.org\b|[\w.+-]+@[\w-]+\.[\w.]+)", re.I)
MAX_MEETUPS = 30
HIDE_AFTER = 3  # distinct reports


class ProfileIn(BaseModel):
    name: str = Field(max_length=24)


@app.get("/api/profile")
def get_profile(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        r = c.execute("SELECT name FROM profiles WHERE user_id=?", (u["id"],)).fetchone()
    return {"name": r["name"] if r else None}


@app.put("/api/profile")
def put_profile(body: ProfileIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    name = body.name.strip()
    if not re.match(NAME_RE, name) or "@" in name or BAD_TEXT.search(name):
        raise HTTPException(400, "Use 2 to 24 letters, numbers or spaces. No emails or links.")
    with db() as c:
        if c.execute("SELECT 1 FROM profiles WHERE lower(name)=lower(?) AND user_id<>?", (name, u["id"])).fetchone():
            raise HTTPException(409, "That name is taken.")
        c.execute("INSERT INTO profiles(user_id,name) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET name=excluded.name", (u["id"], name))
    return {"name": name}


class MeetupIn(BaseModel):
    site: str
    show: str = Field(pattern=KEY_RE, max_length=80)
    kind: str = Field(pattern=r"^(going|trade)$")
    text: str = Field(default="", max_length=140)
    end_date: str = Field(pattern=r"^\d{4}-\d\d-\d\d$")


def _expiry(end_date: str) -> int:
    import calendar
    y, mo, d = (int(x) for x in end_date.split("-"))
    try:
        ts = calendar.timegm((y, mo, d, 0, 0, 0)) + 2 * 86400
    except Exception:
        raise HTTPException(400, "Bad date")
    if ts < now() or ts > now() + 500 * 86400:
        raise HTTPException(400, "That show isn't upcoming.")
    return ts


@app.put("/api/meetups")
def put_meetup(body: MeetupIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if body.site not in SITES:
        raise HTTPException(400, "Unknown site")
    text = re.sub(r"[\x00-\x1f]", " ", body.text).strip()
    if BAD_TEXT.search(text):
        raise HTTPException(400, "No links or email addresses, please. Say where to find you at the show instead.")
    if limited("mw:%d" % u["id"], 40, 3600):
        raise HTTPException(429, "Slow down a little.")
    with db() as c:
        if not c.execute("SELECT 1 FROM profiles WHERE user_id=?", (u["id"],)).fetchone():
            raise HTTPException(400, "Pick a display name first.")
        n = c.execute("SELECT COUNT(*) n FROM meetups WHERE user_id=?", (u["id"],)).fetchone()["n"]
        have = c.execute("SELECT 1 FROM meetups WHERE user_id=? AND site=? AND show_id=? AND kind=?", (u["id"], body.site, body.show, body.kind)).fetchone()
        if not have and n >= MAX_MEETUPS:
            raise HTTPException(413, "You have too many active entries. Remove some first.")
        c.execute("INSERT INTO meetups(user_id,site,show_id,kind,text,expires,created) VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,site,show_id,kind) DO UPDATE SET text=excluded.text, expires=excluded.expires, hidden=0",
                  (u["id"], body.site, body.show, body.kind, text, _expiry(body.end_date), now()))
    return {"ok": True}


@app.delete("/api/meetups")
def del_meetup(site: str, show: str, kind: str, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        c.execute("DELETE FROM meetups WHERE user_id=? AND site=? AND show_id=? AND kind=?", (u["id"], site, show, kind))
    return {"ok": True}


@app.get("/api/meetups")
def get_meetups(site: str, show: str, req: Request, resp: Response):
    """Counts for everyone signed in. Names and notes are shown only to people who are also marked as going."""
    u = current_user(req, resp)
    with db() as c:
        rows = c.execute("SELECT m.id, m.user_id, m.kind, m.text, p.name FROM meetups m JOIN profiles p ON p.user_id=m.user_id WHERE m.site=? AND m.show_id=? AND m.hidden=0 AND m.expires>? ORDER BY m.created",
                         (site, show, now())).fetchall()
    mine = {r["kind"]: r["text"] for r in rows if r["user_id"] == u["id"]}
    going = [r for r in rows if r["kind"] == "going"]
    out = {"going": len(going), "trade": sum(1 for r in rows if r["kind"] == "trade"), "me": {"going": "going" in mine, "trade": mine.get("trade"), "note": mine.get("going", "")}, "people": None}
    if "going" in mine:
        trade = {r["user_id"]: r["text"] for r in rows if r["kind"] == "trade"}
        out["people"] = [{"id": r["id"], "name": r["name"], "note": r["text"], "trade": trade.get(r["user_id"], ""), "mine": r["user_id"] == u["id"]} for r in going]
    return out


class ReportIn(BaseModel):
    id: int


@app.post("/api/meetups/report")
def report_meetup(body: ReportIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if limited("rp:%d" % u["id"], 20, 3600):
        raise HTTPException(429, "Too many reports.")
    with db() as c:
        row = c.execute("SELECT user_id FROM meetups WHERE id=?", (body.id,)).fetchone()
        if not row or row["user_id"] == u["id"]:
            raise HTTPException(404, "Not found")
        c.execute("INSERT OR IGNORE INTO reports(meetup_id,reporter,created) VALUES(?,?,?)", (body.id, u["id"], now()))
        if c.execute("SELECT COUNT(*) n FROM reports WHERE meetup_id=?", (body.id,)).fetchone()["n"] >= HIDE_AFTER:
            c.execute("UPDATE meetups SET hidden=1 WHERE id=?", (body.id,))
    return {"ok": True}


# ───────────── feedback (anyone, no account) ─────────────
class FeedbackIn(BaseModel):
    message: str = Field(min_length=3, max_length=2000)
    contact: str = Field(default="", max_length=200)
    source: str = Field(default="", max_length=60)
    website: str = ""  # honeypot: real people leave this empty


def send_mail(to: str, subject: str, text: str) -> None:
    if not RESEND_API_KEY:
        log.warning("MAIL NOT CONFIGURED; would send to %s: %s", to, subject)
        return
    body = json.dumps({"from": MAIL_FROM, "to": [to], "subject": subject, "text": text}).encode()
    req = urllib.request.Request("https://api.resend.com/emails", data=body, method="POST",
                                 headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json", "User-Agent": "collectandcrawl/1.0"})
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:
        log.error("mail failed: %s", type(e).__name__)


@app.post("/api/feedback")
def feedback(body: FeedbackIn, req: Request):
    same_origin(req, sites=True)
    if body.website:
        return {"ok": True}  # a bot; pretend it worked
    if limited("fb:" + client_ip(req), 5, 3600):
        raise HTTPException(429, "Thanks! That's plenty for now. Try again later.")
    src = re.sub(r"[^A-Za-z0-9.\-]", "", body.source)[:60]
    msg, contact = re.sub(r"[\x00-\x08\x0b-\x1f]", " ", body.message).strip(), re.sub(r"[\x00-\x1f]", " ", body.contact).strip()
    with db() as c:
        c.execute("INSERT INTO feedback(created,source,message,contact) VALUES(?,?,?,?)", (now(), src, msg, contact))
    if ADMIN_EMAILS:
        send_mail(sorted(ADMIN_EMAILS)[0], f"Feedback from {src or 'the hub'}", f"{msg}\n\nReply to: {contact or '(not given)'}")
    return {"ok": True}


# ───────────── show suggestions (anyone; nothing goes public until an admin confirms the date) ─────────────
class SuggestIn(BaseModel):
    name: str = Field(min_length=3, max_length=140)
    dates: str = Field(min_length=3, max_length=80)
    place: str = Field(min_length=3, max_length=120)
    link: str = Field(default="", max_length=300)
    notes: str = Field(default="", max_length=600)
    contact: str = Field(default="", max_length=200)
    source: str = Field(default="", max_length=60)
    website: str = ""  # honeypot


def _clean(t: str) -> str:
    return re.sub(r"[\x00-\x1f]", " ", t).strip()


@app.post("/api/suggest")
def suggest(body: SuggestIn, req: Request):
    same_origin(req)
    if body.website:
        return {"ok": True}
    if limited("sg:" + client_ip(req), 8, 3600):
        raise HTTPException(429, "Thanks! That's plenty for now. Try again later.")
    link = _clean(body.link)
    if link and not re.match(r"^https?://[^\s]+$", link):
        raise HTTPException(400, "The link should start with http:// or https://")
    f = {k: _clean(getattr(body, k)) for k in ("name", "dates", "place", "notes", "contact")}
    src = re.sub(r"[^A-Za-z0-9.\-]", "", body.source)[:60]
    with db() as c:
        c.execute("INSERT INTO suggestions(created,source,name,dates,place,link,notes,contact) VALUES(?,?,?,?,?,?,?,?)", (now(), src, f["name"], f["dates"], f["place"], link, f["notes"], f["contact"]))
    if ADMIN_EMAILS:
        send_mail(sorted(ADMIN_EMAILS)[0], f"Show suggestion for {src or 'the hub'}: {f['name']}", f"{f['name']}\n{f['dates']}\n{f['place']}\n{link}\n\n{f['notes']}\n\nReply to: {f['contact'] or '(not given)'}")
    return {"ok": True}


@app.get("/api/admin/suggestions")
def admin_suggestions(req: Request, resp: Response):
    require_admin(req, resp)
    with db() as c:
        return {"items": [dict(r) for r in c.execute("SELECT * FROM suggestions ORDER BY (status='new') DESC, id DESC LIMIT 200")]}


class SuggestStatus(BaseModel):
    status: str


@app.post("/api/admin/suggestions/{sid}")
def admin_suggestion_set(sid: int, body: SuggestStatus, req: Request, resp: Response):
    same_origin(req)
    require_admin(req, resp)
    if body.status not in ("new", "added", "rejected"):
        raise HTTPException(400, "Bad status")
    with db() as c:
        c.execute("UPDATE suggestions SET status=? WHERE id=?", (body.status, sid))
    return {"ok": True}


# ───────────── show suggestions for the show log: search the crawlers near a ZIP as you type ─────────────
_SS_CACHE: dict = {}
SS_SITES = ["cardcrawl.cloud", "recordcrawl.cloud", "bladecrawl.cloud", "coincrawl.cloud", "comiccrawl.cloud"]


@app.get("/api/show-suggest")
def show_suggest(req: Request, resp: Response, q: str = "", zip: str = "", radius: int = 100, upcoming: int = 0):
    import concurrent.futures as cf
    import datetime as dt
    from urllib.parse import urlencode
    if limited("ss:" + client_ip(req), 240, 3600):
        raise HTTPException(429, "Slow down a little")
    q = re.sub(r"[\x00-\x1f]", " ", q).strip()[:60]
    radius = max(5, min(int(radius), 500))
    if not re.fullmatch(r"\d{5}", zip or ""):
        zip = ""
        try:
            with db() as c:
                zip = (_saved_place(c, current_user(req, resp)["id"])[0]) or ""
        except HTTPException:
            pass
    if not zip:
        return {"zip": None, "items": []}
    key = (q.lower(), zip, radius, int(bool(upcoming)))
    hit = _SS_CACHE.get(key)
    if hit and hit[0] > time.time():
        return {"zip": zip, "items": hit[1]}
    today = dt.datetime.now(dt.timezone.utc).date()
    lo, hi = (today if upcoming else today - dt.timedelta(days=45)).isoformat(), (today + dt.timedelta(days=(180 if upcoming else 120))).isoformat()

    def one(site):
        qs = {"near": zip, "radius": radius, "when": "all", "sort": "date", "limit": 60}
        if q:
            qs["q"] = q
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://{site}/api/search?{urlencode(qs)}", headers={"User-Agent": "collectandcrawl-suggest/1.0"}), timeout=10) as r:
                return [{"site": site, "id": h["id"], "name": h["name"], "start_date": h["start_date"], "end_date": h.get("end_date"), "city": h.get("city"), "state": h.get("state_abbrev"),
                         "distance_mi": h.get("distance_mi"), "unconfirmed": h.get("source") == "listing"} for h in json.load(r).get("hits", []) if lo <= str(h.get("start_date")) <= hi]
        except Exception as e:
            log.error("show-suggest %s failed: %s", site, type(e).__name__)
            return []
    with cf.ThreadPoolExecutor(5) as ex:
        out = [h for part in ex.map(one, SS_SITES) for h in part]
    t = today.isoformat()
    out.sort(key=lambda h: (abs((dt.date.fromisoformat(h["start_date"]) - today).days), h.get("distance_mi") or 0))
    out = out[:(20 if upcoming else 8)]
    if len(_SS_CACHE) > 500:
        _SS_CACHE.clear()
    _SS_CACHE[key] = (time.time() + 300, out)
    return {"zip": zip, "items": out}


# ───────────── trip planner: every show near a ZIP in a date range, across all crawlers ─────────────
_TRIP_CACHE: dict = {}


@app.get("/api/trip")
def trip(req: Request, zip: str = "", radius: int = 100, date_from: str = "", date_to: str = ""):
    import concurrent.futures as cf
    import datetime as dt
    from urllib.parse import urlencode
    if limited("trip:" + client_ip(req), 120, 3600):
        raise HTTPException(429, "Slow down a little")
    if not re.fullmatch(r"\d{5}", zip or ""):
        raise HTTPException(400, "Enter a 5-digit ZIP")
    try:
        d0, d1 = dt.date.fromisoformat(date_from), dt.date.fromisoformat(date_to)
    except ValueError:
        raise HTTPException(400, "Pick a start and end date")
    today = dt.datetime.now(dt.timezone.utc).date()
    d0 = max(d0, today)
    if d1 < d0 or (d1 - d0).days > 120:
        raise HTTPException(400, "Pick a range of up to 120 days, starting today or later")
    radius = max(10, min(int(radius), 1000))
    key = (zip, radius, d0.isoformat(), d1.isoformat())
    hit = _TRIP_CACHE.get(key)
    if hit and hit[0] > time.time():
        return hit[1]

    def one(site):
        qs = urlencode({"near": zip, "radius": radius, "when": "all", "date_from": d0.isoformat(), "date_to": d1.isoformat(), "sort": "date", "limit": 200})
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://{site}/api/search?{qs}", headers={"User-Agent": "collectandcrawl-trip/1.0"}), timeout=15) as r:
                d = json.load(r)
            return site, [{"site": site, "id": h["id"], "name": h["name"], "start_date": h["start_date"], "end_date": h.get("end_date"), "city": h.get("city"), "state": h.get("state_abbrev"),
                           "venue": h.get("venue"), "lat": h.get("lat"), "lon": h.get("lon"), "distance_mi": h.get("distance_mi"), "unconfirmed": h.get("source") == "listing"} for h in d.get("hits", [])], d.get("total", 0), True, d.get("center")
        except Exception as e:
            log.error("trip %s failed: %s", site, type(e).__name__)
            return site, [], 0, False, None
    with cf.ThreadPoolExecutor(5) as ex:
        res = list(ex.map(one, SS_SITES))
    center = next((r[4] for r in res if r[4]), None)
    items = sorted([h for r in res for h in r[1]], key=lambda h: (h["start_date"], h.get("distance_mi") or 0))
    out = {"zip": zip, "radius": radius, "from": d0.isoformat(), "to": d1.isoformat(), "center": center, "items": items, "failed": [r[0] for r in res if not r[3]], "truncated": [r[0] for r in res if r[2] > len(r[1])]}
    if not out["failed"]:
        if len(_TRIP_CACHE) > 300:
            _TRIP_CACHE.clear()
        _TRIP_CACHE[key] = (time.time() + 600, out)
    return out


@app.get("/api/admin/feedback")
def admin_feedback(req: Request, resp: Response):
    require_admin(req, resp)
    with db() as c:
        return {"items": [dict(r) for r in c.execute("SELECT id, created, source, message, contact FROM feedback ORDER BY id DESC LIMIT 100")]}


# ───────────── reminders: one email, once, when a starred show is about to start (opt-in, one-click unsubscribe) ─────────────
class RemindIn(BaseModel):
    enabled: bool


@app.get("/api/reminders")
def get_reminders(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        r = c.execute("SELECT enabled FROM reminders WHERE user_id=?", (u["id"],)).fetchone()
    return {"enabled": bool(r and r["enabled"])}


@app.put("/api/reminders")
def put_reminders(body: RemindIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        c.execute("INSERT INTO reminders(user_id,enabled,token) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled", (u["id"], int(body.enabled), secrets.token_urlsafe(18)))
    return {"enabled": body.enabled}


def run_reminders(today: str | None = None, days: int = 7) -> int:
    """Email each opted-in user once about starred shows starting in the next `days` days. Safe to run repeatedly."""
    import datetime as dt
    t0 = dt.date.fromisoformat(today) if today else dt.datetime.now(dt.timezone.utc).date()
    t1 = t0 + dt.timedelta(days=days)
    sent = 0
    with db() as c:
        users = c.execute("SELECT u.id, u.email, r.token FROM reminders r JOIN users u ON u.id=r.user_id WHERE r.enabled=1").fetchall()
        for u in users:
            due = []
            for s in c.execute("SELECT key, data FROM stars WHERE user_id=?", (u["id"],)):
                d = json.loads(s["data"])
                if t0.isoformat() <= str(d.get("date", "")) <= t1.isoformat() and not c.execute("SELECT 1 FROM reminder_log WHERE user_id=? AND key=?", (u["id"], s["key"])).fetchone():
                    due.append((s["key"], d))
            if not due:
                continue
            lines = [f"- {d['name']}: {d['date']}{' in ' + d['place'] if d.get('place') else ''}{chr(10) + '  ' + d['url'] if d.get('url') else ''}" for _, d in sorted(due, key=lambda x: x[1]["date"])]
            text = ("Shows you starred are coming up:\n\n" + "\n".join(lines) + "\n\nDates change, so confirm with the organizer before you go.\n\n"
                    f"Stop these emails: {SITE_URL}/unsubscribe?u={u['id']}&t={u['token']}")
            send_mail(u["email"], f"{len(due)} starred show{'s' if len(due) != 1 else ''} coming up", text)
            for k, _ in due:
                c.execute("INSERT OR IGNORE INTO reminder_log(user_id,key,sent) VALUES(?,?,?)", (u["id"], k, now()))
            sent += 1
    return sent


# ───────────── weekend digest: Thursday email of shows near your saved ZIP this weekend (opt-in, one-click unsubscribe) ─────────────
class DigestIn(BaseModel):
    enabled: bool


def _saved_place(c, uid: int):
    r = c.execute("SELECT data FROM prefs WHERE user_id=?", (uid,)).fetchone()
    d = json.loads(r["data"]) if r else {}
    return d.get("zip"), int(d.get("radius") or 50)


@app.get("/api/digest")
def get_digest(req: Request, resp: Response):
    u = current_user(req, resp)
    with db() as c:
        r = c.execute("SELECT enabled FROM digest WHERE user_id=?", (u["id"],)).fetchone()
        z, rad = _saved_place(c, u["id"])
    return {"enabled": bool(r and r["enabled"]), "zip": z, "radius": rad}


@app.put("/api/digest")
def put_digest(body: DigestIn, req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    with db() as c:
        if body.enabled and not _saved_place(c, u["id"])[0]:
            raise HTTPException(400, "Save your ZIP first (Settings above), so we know where to look.")
        c.execute("INSERT INTO digest(user_id,enabled,token) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET enabled=excluded.enabled", (u["id"], int(body.enabled), secrets.token_urlsafe(18)))
    return {"enabled": body.enabled}


def _weekend_shows(zip_: str, radius: int) -> list[tuple[str, dict]]:
    import concurrent.futures as cf
    from urllib.parse import urlencode
    names = {"cardcrawl.cloud": "CardCrawl", "recordcrawl.cloud": "RecordCrawl", "bladecrawl.cloud": "BladeCrawl", "coincrawl.cloud": "CoinCrawl", "comiccrawl.cloud": "ComicCrawl"}

    def one(site):
        q = urlencode({"near": zip_, "radius": radius, "when": "weekend", "sort": "date", "limit": 8})
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://{site}/api/search?{q}", headers={"User-Agent": "collectandcrawl-digest/1.0"}), timeout=15) as r:
                return [(site, h) for h in json.load(r).get("hits", [])]
        except Exception as e:
            log.error("digest fetch %s failed: %s", site, type(e).__name__)
            return []
    with cf.ThreadPoolExecutor(5) as ex:
        out = [h for part in ex.map(one, names) for h in part]
    return sorted(out, key=lambda x: (str(x[1].get("start_date")), x[1].get("distance_mi") or 0))


def _digest_text(hits: list, radius: int, link: str) -> str:
    lines = []
    unconfirmed = sum(1 for _, h in hits if h.get("source") == "listing")
    for site, h in hits:
        when = h["start_date"] + (f" to {h['end_date']}" if h.get("end_date") and h["end_date"] != h["start_date"] else "")
        flag = "[DATE NOT CONFIRMED] " if h.get("source") == "listing" else ""
        lines.append(f"- {flag}{h['name']}: {when}\n  {h.get('city')}, {h.get('state_abbrev')}" + (f" · {round(h['distance_mi'])} mi away" if h.get("distance_mi") is not None else "") + f"\n  https://{site}/show/{h['id']}")
    warn = (f"Heads up: {unconfirmed} of the {len(hits)} below {'has a date' if unconfirmed == 1 else 'have dates'} we haven't confirmed with the organizer "
            f"(marked [DATE NOT CONFIRMED]). Check the organizer's website or social page before you drive.\n\n") if unconfirmed else ""
    return (f"Shows within {radius} miles of you this weekend:\n\n" + warn + "\n".join(lines) + "\n\nDates change, so confirm with the organizer before you go.\n\n" + link)


def run_digest(force_user: int | None = None) -> int:
    """Send each opted-in user one email per week (or just `force_user`, as a preview). Skips users with nothing near them."""
    import datetime as dt
    wk = dt.datetime.now(dt.timezone.utc).strftime("%G-W%V")
    sent = 0
    with db() as c:
        q = "SELECT u.id, u.email, d.token, d.last_week FROM digest d JOIN users u ON u.id=d.user_id WHERE " + ("u.id=?" if force_user else "d.enabled=1 AND d.last_week!=?")
        for u in c.execute(q, (force_user if force_user else wk,)).fetchall():
            z, rad = _saved_place(c, u["id"])
            if not z:
                continue
            hits = _weekend_shows(z, rad)
            if not hits:
                if force_user:
                    send_mail(u["email"], "Your weekend digest preview", f"Nothing is listed within {rad} miles of {z} this weekend. If a show is missing, you can suggest one at {SITE_URL}/suggest")
                    sent += 1
                continue
            text = _digest_text(hits, rad, f"Stop these emails: {SITE_URL}/unsubscribe?u={u['id']}&t={u['token']}&k=digest")
            send_mail(u["email"], f"{len(hits)} show{'s' if len(hits) != 1 else ''} near you this weekend", text)
            if not force_user:
                c.execute("UPDATE digest SET last_week=? WHERE user_id=?", (wk, u["id"]))
            sent += 1
    return sent


@app.post("/api/digest/preview")
def digest_preview(req: Request, resp: Response):
    same_origin(req)
    u = current_user(req, resp)
    if limited("dgp:" + str(u["id"]), 3, 3600):
        raise HTTPException(429, "That's enough previews for now. Try again later.")
    with db() as c:
        if not _saved_place(c, u["id"])[0]:
            raise HTTPException(400, "Save your ZIP first, so we know where to look.")
        if not c.execute("SELECT 1 FROM digest WHERE user_id=?", (u["id"],)).fetchone():
            c.execute("INSERT INTO digest(user_id,enabled,token) VALUES(?,0,?)", (u["id"], secrets.token_urlsafe(18)))
    run_digest(force_user=u["id"])
    return {"ok": True}


def _reminder_loop() -> None:
    time.sleep(120)
    while True:
        try:
            if 13 <= time.gmtime().tm_hour <= 15:  # mornings in the US
                run_reminders()
                if time.gmtime().tm_wday == 3:  # Thursday
                    run_digest()
        except Exception as e:
            log.error("reminders failed: %s", type(e).__name__)
        time.sleep(3600)


@app.get("/unsubscribe", response_class=HTMLResponse)
def unsub_page(u: int = 0, t: str = "", k: str = ""):
    safe = "".join(ch for ch in t if ch.isalnum() or ch in "-_")[:40]
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content=noindex><title>Unsubscribe</title>
<style>html{{background:#0b0f17}}</style><body style="font-family:system-ui;color:#f4f4f5;display:grid;place-items:center;min-height:100vh;margin:0"><form method=post action="/api/unsubscribe" style="text-align:center;max-width:340px;padding:20px">
<h1 style="margin:0 0 8px">{'Stop the weekend digest?' if k == 'digest' else 'Stop reminders?'}</h1><p style="color:#a1a1aa">{"We'll stop the weekly email of shows near you." if k == 'digest' else "We'll stop emailing you about starred shows."}</p><input type=hidden name=k value="{'digest' if k == 'digest' else ''}"><input type=hidden name=u value="{int(u)}"><input type=hidden name=t value="{safe}">
<button style="background:#fbbf24;color:#1a1005;border:0;border-radius:10px;padding:12px 22px;font-weight:700;font-size:16px;cursor:pointer">Unsubscribe</button></form>""", headers={"Cache-Control": "no-store"})


@app.post("/api/unsubscribe", response_class=HTMLResponse)
async def unsub(req: Request):
    form = await req.form()
    tbl = "digest" if form.get("k") == "digest" else "reminders"  # fixed table names only
    with db() as c:
        row = c.execute(f"SELECT token FROM {tbl} WHERE user_id=?", (int(form.get("u", 0) or 0),)).fetchone()
        ok = bool(row) and secrets.compare_digest(row["token"], str(form.get("t", "")))
        if ok:
            c.execute(f"UPDATE {tbl} SET enabled=0 WHERE user_id=?", (int(form["u"]),))
    return HTMLResponse("<!doctype html><meta charset=utf-8><style>html{background:#0b0f17}</style><body style='font-family:system-ui;color:#f4f4f5;padding:40px'>" + ("Done. You won't get more of these emails." if ok else "That link isn't valid.") + " <a style='color:#fbbf24' href='/'>Back</a>", status_code=200 if ok else 400)


# ───────────── sync ─────────────
class SyncItem(BaseModel):
    id: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    updated: int = Field(ge=0, le=4_102_444_800_000)  # client clock, ms
    deleted: bool = False
    data: dict | None = None


class SyncIn(BaseModel):
    since: int = Field(ge=0, default=0)
    items: list[SyncItem] = Field(default_factory=list, max_length=MAX_ITEMS)


def gc_photos(c, uid: int) -> None:
    """Drop stored photos that no item references any more (after a one-hour grace for uploads in flight)."""
    ref: set[str] = set()
    for r in c.execute("SELECT data FROM items WHERE user_id=? AND deleted=0", (uid,)):
        try:
            ref.update(json.loads(r["data"] or "{}").get("photos", []))
        except Exception:
            pass
    for r in c.execute("SELECT id FROM photos WHERE user_id=? AND created<?", (uid, now() - 3600)).fetchall():
        if r["id"] not in ref:
            c.execute("DELETE FROM photos WHERE user_id=? AND id=?", (uid, r["id"]))
            try:
                storage.delete(f"photos/{uid}/{r['id']}")
            except Exception:
                log.error("photo gc failed")


@app.post("/api/sync")
def sync(body: SyncIn, req: Request, resp: Response):
    """Two-way sync. Per item, the newer client timestamp wins; deletions are kept as tombstones so they reach other devices."""
    same_origin(req)
    u = current_user(req, resp)
    if limited("sync:%d" % u["id"], 120, 3600):
        raise HTTPException(429, "Too many syncs. Try again later.")
    with db() as c:
        srv = c.execute("SELECT srv FROM users WHERE id=?", (u["id"],)).fetchone()["srv"]
        total = c.execute("SELECT COUNT(*) n FROM items WHERE user_id=? AND deleted=0", (u["id"],)).fetchone()["n"]
        cap = item_cap(u)
        mine = item_count(c, u["id"])
        rejected: list[str] = []
        for it in body.items:
            data = None
            if not it.deleted:
                ph = (it.data or {}).get("photos", [])
                if not isinstance(ph, list) or len(ph) > 12 or not all(isinstance(x, str) and re.match(PID_RE, x) for x in ph):
                    raise HTTPException(400, "Bad photo list")
                data = json.dumps(it.data or {}, separators=(",", ":"))
                if len(data.encode()) > MAX_ITEM_BYTES:
                    raise HTTPException(413, "An item is too large")
            cur = c.execute("SELECT updated, deleted FROM items WHERE user_id=? AND id=?", (u["id"], it.id)).fetchone()
            if cur and cur["updated"] >= it.updated:
                continue  # server copy is newer or the same
            is_log = it.id.startswith("log_")
            adding = not it.deleted and (not cur or bool(cur["deleted"]))
            if adding:
                if cap is not None and not is_log and mine >= cap:
                    rejected.append(it.id)      # free account at its limit: existing items are untouched, new ones wait on the device
                    continue
                if total >= MAX_ITEMS:
                    raise HTTPException(413, "Item limit reached")
                total += 1
                mine += 0 if is_log else 1
            elif it.deleted and cur and not cur["deleted"]:
                total -= 1
                mine -= 0 if is_log else 1
            srv += 1
            c.execute("INSERT INTO items(user_id,id,data,updated,deleted,srv) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,id) DO UPDATE SET data=excluded.data, updated=excluded.updated, deleted=excluded.deleted, srv=excluded.srv",
                      (u["id"], it.id, data, it.updated, int(it.deleted), srv))
        c.execute("UPDATE users SET srv=? WHERE id=?", (srv, u["id"]))
        if body.items:
            gc_photos(c, u["id"])
        rows = c.execute("SELECT id, data, updated, deleted, srv FROM items WHERE user_id=? AND srv>? ORDER BY srv", (u["id"], body.since)).fetchall()
    out = {"srv": srv, "items": [{"id": r["id"], "updated": r["updated"], "deleted": bool(r["deleted"]), "data": json.loads(r["data"]) if r["data"] else None} for r in rows]}
    out["plan"], out["cap"], out["count"], out["rejected"] = u["plan"], cap, mine, rejected
    if rejected:
        out["message"] = UPGRADE_MSG.format(cap=cap)
    return out


@app.post("/api/b", include_in_schema=False, status_code=204)
def screen_beacon(req: Request, w: int = 0, v: str = ""):
    try:
        from . import hits
        hits.SITE = hits.SITE or "collectandcrawl"
        hits.SINK = hits.SINK or _store_hits
        hits.beacon(req, w, v)
    except Exception:
        pass
    return Response(status_code=204)


@app.get("/api/health")
def health():
    return {"ok": True}


# ───────────── static pages ─────────────
PAGES = {"volunteering": "volunteering.html", "about": "about.html", "manifest.webmanifest": "manifest.webmanifest", "sw.js": "sw.js", "icon-192.png": "icon-192.png", "icon-512.png": "icon-512.png", "apple-touch-icon.png": "apple-touch-icon.png", "feedback": "feedback.html", "admin": "admin.html", "connect": "connect.html", "privacy": "privacy.html", "terms": "terms.html", "how-it-works": "privacy.html", "": "index.html", "index.html": "index.html", "collection.html": "collection.html", "favicon.svg": "favicon.svg", "hub-theme.css": "hub-theme.css", "hub-theme.js": "hub-theme.js", "fonts/fraunces-latin-wght-normal.woff2": "fonts/fraunces-latin-wght-normal.woff2", "fonts/source-sans-3-latin-wght-normal.woff2": "fonts/source-sans-3-latin-wght-normal.woff2", "og.png": "og.png", "suggest": "suggest.html", "trip": "trip.html", "organize": "organize.html", "record": "record.html", "leaflet/leaflet.js": "leaflet/leaflet.js", "leaflet/leaflet.css": "leaflet/leaflet.css", "vendor/heic2any.min.js": "vendor/heic2any.min.js"}


# ───────────── monthly freshness report ─────────────
_fresh_lock = threading.Lock()


def run_freshness(links: bool = True) -> dict:
    """Check every crawler's public data, store the report, email it to the first admin. One run at a time."""
    from . import freshness
    if not _fresh_lock.acquire(blocking=False):
        return {"busy": True}
    try:
        rep = freshness.run(links=links)
        with db() as c:
            c.execute("INSERT INTO freshness_runs(ran, report) VALUES(?,?)", (now(), json.dumps(rep)))
            c.execute("DELETE FROM freshness_runs WHERE id NOT IN (SELECT id FROM freshness_runs ORDER BY id DESC LIMIT 24)")
        if ADMIN_EMAILS:
            send_mail(sorted(ADMIN_EMAILS)[0], f"Collect & Crawl freshness report {rep['date']}", freshness.to_text(rep) + f"\nFull report: {SITE_URL}/admin")
        return rep
    finally:
        _fresh_lock.release()


def _freshness_loop() -> None:
    time.sleep(300)
    while True:
        try:
            with db() as c:
                last = c.execute("SELECT MAX(ran) m FROM freshness_runs").fetchone()["m"] or 0
            if now() - last > 30 * 86400 and 13 <= time.gmtime().tm_hour <= 16:
                run_freshness()
        except Exception as e:
            log.error("freshness failed: %s", type(e).__name__)
        time.sleep(3600)


@app.get("/api/admin/freshness")
def admin_freshness(req: Request, resp: Response):
    require_admin(req, resp)
    with db() as c:
        r = c.execute("SELECT ran, report FROM freshness_runs ORDER BY id DESC LIMIT 1").fetchone()
    return {"ran": r["ran"], "report": json.loads(r["report"]), "running": _fresh_lock.locked()} if r else {"ran": None, "running": _fresh_lock.locked()}


@app.post("/api/admin/freshness/run")
def admin_freshness_run(req: Request, resp: Response):
    same_origin(req)
    require_admin(req, resp)
    if _fresh_lock.locked():
        return {"started": False, "running": True}
    threading.Thread(target=run_freshness, daemon=True, name="freshness-now").start()
    return {"started": True}


# ───────────── Neighborly (separate project; admin-only, never linked from the public pages) ─────────────
def run_neighborly_check() -> dict:
    """Ask Neighborly for its status; email the first admin when its data is due for a rebuild, at most once every 30 days."""
    r = neighborly.fetch_status(NEIGHBORLY_URL)
    if r["ok"] and r["due"] and ADMIN_EMAILS:
        with db() as c:
            last = c.execute("SELECT MAX(ran) m FROM neighborly_reminders").fetchone()["m"] or 0
            if now() - last > 30 * 86400:
                send_mail(sorted(ADMIN_EMAILS)[0], "Neighborly data is due for a rebuild", neighborly.reminder_text(r, f"{SITE_URL}/admin#neighborly"))
                c.execute("INSERT INTO neighborly_reminders(ran) VALUES(?)", (now(),))
                c.execute("DELETE FROM neighborly_reminders WHERE ran < ?", (now() - 365 * 86400,))
    return r


def _neighborly_loop() -> None:
    time.sleep(600)
    while True:
        try:
            if NEIGHBORLY_URL and 13 <= time.gmtime().tm_hour <= 16:
                run_neighborly_check()
        except Exception as e:
            log.error("neighborly check failed: %s", type(e).__name__)
        time.sleep(3600)


@app.get("/api/admin/journal")
def admin_journal(req: Request, resp: Response):
    require_admin(req, resp)
    if not (JOURNAL_URL and JOURNAL_STATUS_TOKEN):
        return {"configured": False}
    return {"configured": True, "url": JOURNAL_URL, **journal.fetch_summary(JOURNAL_URL, JOURNAL_STATUS_TOKEN)}


@app.get("/api/admin/neighborly")
def admin_neighborly(req: Request, resp: Response):
    require_admin(req, resp)
    if not NEIGHBORLY_URL:
        return {"configured": False}
    return {"configured": True, "url": NEIGHBORLY_URL, **neighborly.fetch_status(NEIGHBORLY_URL)}


@app.get("/robots.txt", include_in_schema=False)
def robots():
    return PlainTextResponse(f"User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /admin\nDisallow: /connect\nDisallow: /volunteering\nDisallow: /auth/\nSitemap: {SITE_URL}/sitemap.xml\n")


@app.get("/sitemap.xml", include_in_schema=False)
def sitemap():
    pages = ["", "about", "how-it-works", "feedback", "suggest", "trip"]
    urls = [f"<url><loc>{SITE_URL}/{p}</loc></url>" for p in pages]
    return Response('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + "\n".join(urls) + "\n</urlset>\n", media_type="application/xml")


@app.get("/{path:path}", include_in_schema=False)
def static(path: str, req: Request):
    f = PAGES.get(path.strip("/"))
    if is_alias(req) and path.strip("/") == "connect":
        return FileResponse(ROOT / "neighborly-connect.html", media_type=None, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
    if f == "admin.html":
        try:
            require_admin(req)  # the page itself is only served to the admin; everyone else sees a plain 404
        except HTTPException:
            raise HTTPException(404, "Not found")
    if not f:
        raise HTTPException(404, "Not found")
    if f and f.endswith(".html") and f != "admin.html":  # the hub's own pages count too, so hub-to-crawler traffic has a start
        try:
            from . import hits
            hits.SITE = hits.SITE or "collectandcrawl"
            hits.SINK = hits.SINK or _store_hits
            hits.record(req, "/" + path.strip("/"))
        except Exception:
            pass
    types = {".webmanifest": "application/manifest+json", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2"}
    return FileResponse(ROOT / f, media_type=types.get(Path(f).suffix), headers={"Cache-Control": "no-cache"})

