import json, os, re, tempfile
os.environ["HUB_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["SITE_URL"] = "http://testserver"
import logging
from fastapi.testclient import TestClient
from api import main

def login(c, caplog, email="a@b.co"):
    with caplog.at_level(logging.WARNING, logger="hub"):
        assert c.post("/api/auth/request", json={"email": email}).status_code == 200
    tok = re.findall(r"token=([\w-]+)", caplog.text)[-1]
    r = c.post("/api/auth/verify", data={"token": tok}, follow_redirects=False)
    assert r.status_code == 303
    return tok

def test_flow(caplog):
    with TestClient(main.app) as c:
        assert c.get("/api/me").status_code == 401
        tok = login(c, caplog)
        assert c.get("/api/me").json()["email"] == "a@b.co"
        assert c.post("/api/auth/verify", data={"token": tok}).status_code == 400  # single use
        r = c.post("/api/sync", json={"since": 0, "items": [{"id": "x1", "updated": 10, "data": {"name": "Coin"}}]})
        assert r.json()["items"][0]["data"]["name"] == "Coin"
        # older write loses
        c.post("/api/sync", json={"items": [{"id": "x1", "updated": 5, "data": {"name": "Old"}}]})
        got = c.post("/api/sync", json={"since": 0}).json()["items"]
        assert got[0]["data"]["name"] == "Coin"
        # delete tombstone reaches other devices
        s = c.post("/api/sync", json={"items": [{"id": "x1", "updated": 20, "deleted": True}]}).json()
        assert s["items"][0]["deleted"] is True
        assert c.post("/api/sync", json={"since": s["srv"]}).json()["items"] == []

def test_isolation_and_limits(caplog):
    with TestClient(main.app) as a, TestClient(main.app) as b:
        login(a, caplog, "u1@x.co"); login(b, caplog, "u2@x.co")
        a.post("/api/sync", json={"items": [{"id": "p", "updated": 1, "data": {"n": 1}}]})
        assert b.post("/api/sync", json={}).json()["items"] == []
        assert a.post("/api/sync", json={"items": [{"id": "big", "updated": 1, "data": {"n": "x" * 5000}}]}).status_code == 413
        assert a.post("/api/sync", json={"items": [{"id": "bad id!", "updated": 1}]}).status_code == 422
        assert a.post("/api/sync", json={}, headers={"origin": "https://evil.com"}).status_code == 403
        assert a.delete("/api/account").status_code == 200
        assert a.get("/api/me").status_code == 401

def test_pages():
    with TestClient(main.app) as c:
        assert c.get("/").status_code == 200
        assert c.get("/collection.html").status_code == 200
        assert c.get("/../etc/passwd").status_code == 404
        assert c.post("/api/auth/request", json={"email": "nope"}).status_code == 400

def test_prefs_stars_connect(caplog):
    with TestClient(main.app) as c:
        login(c, caplog, "p@x.co")
        assert c.put("/api/prefs", json={"zip": "43215", "radius": 100}).status_code == 200
        assert c.put("/api/prefs", json={"zip": "abc"}).status_code == 422
        assert c.get("/api/prefs").json() == {"zip": "43215", "radius": 100, "mode": None}
        assert c.put("/api/prefs", json={"mode": "seller"}).json()["zip"] == "43215"  # a partial update keeps the rest
        assert c.put("/api/prefs", json={"mode": "dealer"}).status_code == 422
        assert c.get("/api/prefs").json() == {"zip": "43215", "radius": 100, "mode": "seller"}
        star = {"site": "cardcrawl.cloud", "name": "Columbus Card Show", "date": "2027-01-10", "url": "https://example.com/x"}
        assert c.put("/api/stars/cardcrawl.cloud:abc", json=star).status_code == 200
        assert c.put("/api/stars/bad key", json=star).status_code in (400, 404)
        assert c.put("/api/stars/k", json={**star, "url": "javascript:alert(1)"}).status_code == 422
        assert c.put("/api/stars/k", json={**star, "site": "evil.com"}).status_code == 400
        assert c.get("/api/stars").json()["stars"][0]["name"] == "Columbus Card Show"
        tok = c.post("/api/connect", json={"site": "cardcrawl.cloud"}).json()["token"]
        assert c.post("/api/connect", json={"site": "evil.com"}).status_code == 400
        with TestClient(main.app) as f:  # a finder site: bearer token, no cookie
            hd = {"Authorization": "Bearer " + tok}
            assert f.get("/api/prefs", headers=hd).json()["zip"] == "43215"
            assert f.put("/api/stars/cardcrawl.cloud:z", json=star, headers=hd).status_code == 200
            assert f.delete("/api/stars/cardcrawl.cloud:z", headers=hd).status_code == 200
            assert f.get("/api/prefs", headers={"Authorization": "Bearer nope"}).status_code == 401
            assert f.get("/api/prefs").status_code == 401
        assert c.post("/api/auth/logout-all", json={}).status_code == 200
        with TestClient(main.app) as f:
            assert f.get("/api/prefs", headers={"Authorization": "Bearer " + tok}).status_code == 401

def test_short_session_and_headers(caplog):
    with TestClient(main.app) as c:
        with caplog.at_level(logging.WARNING, logger="hub"):
            c.post("/api/auth/request", json={"email": "s@x.co", "remember": False})
        tok = re.findall(r"token=([\w-]+)", caplog.text)[-1]
        r = c.post("/api/auth/verify", data={"token": tok}, follow_redirects=False)
        assert "max-age" not in r.headers["set-cookie"].lower()
        assert c.get("/").headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in c.get("/privacy").headers["content-security-policy"]

def test_passkey_endpoints(caplog):
    with TestClient(main.app) as c:
        assert c.post("/api/passkey/register/options").status_code == 401
        o = c.post("/api/passkey/login/options").json()
        assert o["options"]["rpId"] == "testserver" and o["cid"]
        bad = {"id": "nope", "rawId": "nope", "type": "public-key", "response": {}}
        assert c.post("/api/passkey/login/verify", json={"cid": o["cid"], "credential": bad}).status_code == 400
        assert c.post("/api/passkey/login/verify", json={"cid": o["cid"], "credential": bad}).status_code == 400  # challenge was single use
        login(c, caplog, "k@x.co")
        r = c.post("/api/passkey/register/options").json()
        assert r["options"]["authenticatorSelection"]["residentKey"] == "required" and r["options"]["user"]["name"] == "k@x.co"
        assert c.post("/api/passkey/register/verify", json={"cid": r["cid"], "credential": bad}).status_code == 400
        assert c.get("/api/passkeys").json() == {"passkeys": []}

def test_photos(caplog, tmp_path, monkeypatch):
    monkeypatch.setenv("HUB_PHOTOS", str(tmp_path))
    jpg = b"\xff\xd8\xff" + b"x" * 100
    with TestClient(main.app) as a, TestClient(main.app) as b:
        assert a.put("/api/photos/p1", content=jpg).status_code == 401
        login(a, caplog, "ph1@x.co"); login(b, caplog, "ph2@x.co")
        assert a.put("/api/photos/p1", content=jpg).status_code == 200
        assert a.get("/api/photos/p1").content == jpg
        assert b.get("/api/photos/p1").status_code == 404       # not the owner
        assert a.put("/api/photos/p2", content=b"GIF89a").status_code == 400
        assert a.put("/api/photos/p3", content=b"\xff\xd8\xff" + b"x" * 2_000_000).status_code == 413
        assert a.put("/api/photos/bad id", content=jpg).status_code in (400, 404, 422)
        item = {"id": "i1", "updated": 1, "data": {"name": "x", "photos": ["p1"]}}
        assert a.post("/api/sync", json={"items": [item]}).status_code == 200
        item["data"]["photos"] = ["../etc"]; item["id"] = "i2"
        assert a.post("/api/sync", json={"items": [item]}).status_code == 400
        assert a.delete("/api/photos/p1").status_code == 200 and a.get("/api/photos/p1").status_code == 404
        a.put("/api/photos/p4", content=jpg)
        assert a.delete("/api/account").status_code == 200
        assert not list(tmp_path.rglob("p4"))

def test_photo_gc(caplog, tmp_path, monkeypatch):
    monkeypatch.setenv("HUB_PHOTOS", str(tmp_path))
    jpg = b"\xff\xd8\xff" + b"x" * 50
    with TestClient(main.app) as a:
        login(a, caplog, "gc@x.co")
        a.put("/api/photos/keep", content=jpg); a.put("/api/photos/orphan", content=jpg)
        a.post("/api/sync", json={"items": [{"id": "i", "updated": 1, "data": {"name": "x", "photos": ["keep"]}}]})
        assert a.get("/api/photos/orphan").status_code == 200  # inside the grace hour
        with main.db() as c:
            c.execute("UPDATE photos SET created=1")
        a.post("/api/sync", json={"items": [{"id": "j", "updated": 2, "data": {"name": "y"}}]})
        assert a.get("/api/photos/orphan").status_code == 404 and a.get("/api/photos/keep").status_code == 200

def test_identify_off_and_limits(caplog, monkeypatch):
    jpg = b"\xff\xd8\xff" + b"x" * 50
    with TestClient(main.app) as c:
        assert c.post("/api/identify", content=jpg).status_code == 401
        login(c, caplog, "ai@x.co")
        assert c.get("/api/me").json()["ai"] is False
        assert c.post("/api/identify", content=jpg).status_code == 503   # no key configured
        monkeypatch.setattr(main, "ANTHROPIC_API_KEY", "k")
        assert c.post("/api/identify", content=b"notajpeg").status_code == 400
        def boom(*a, **k): raise OSError("net")
        monkeypatch.setattr(main.urllib.request, "urlopen", boom)
        assert c.post("/api/identify", content=jpg).status_code == 502
        monkeypatch.setattr(main, "AI_PER_USER_DAY", 1)
        assert c.post("/api/identify", content=jpg).status_code == 429

def test_admin_dashboard(caplog, monkeypatch):
    with TestClient(main.app) as c:
        assert c.get("/api/admin/stats").status_code == 401
        login(c, caplog, "owner@x.co")
        assert c.get("/api/admin/stats").status_code == 403
        assert c.get("/admin").status_code == 404  # the page is hidden from non-admins
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"owner@x.co"})
        tok = c.post("/api/connect", json={"site": "cardcrawl.cloud"}, headers={"origin": "http://testserver"}).json()["token"]
        with TestClient(main.app) as other:  # a crawler-site bearer token never reaches admin, even for the admin's account
            assert other.get("/api/admin/stats", headers={"authorization": "Bearer " + tok}).status_code == 403
        assert TestClient(main.app).get("/admin").status_code == 404
        d = c.get("/api/admin/stats").json()
        assert d["users"] >= 1 and len(d["signups"]) == 30 and "email" not in str(d).lower().replace("email (", "")
        assert c.get("/admin").status_code == 200

def test_meetups(caplog):
    with TestClient(main.app) as a, TestClient(main.app) as b, TestClient(main.app) as c3, TestClient(main.app) as c4:
        for cl, em in ((a, "m1@x.co"), (b, "m2@x.co"), (c3, "m3@x.co"), (c4, "m4@x.co")):
            login(cl, caplog, em)
        g = {"site": "cardcrawl.cloud", "show": "s1", "kind": "going", "text": "Table 14", "end_date": "2027-03-14"}
        assert a.put("/api/meetups", json=g).status_code == 400            # no display name yet
        assert a.put("/api/profile", json={"name": "a@b.co"}).status_code == 400
        assert a.put("/api/profile", json={"name": "Alice"}).status_code == 200
        assert b.put("/api/profile", json={"name": "alice"}).status_code == 409  # taken (case-insensitive)
        b.put("/api/profile", json={"name": "Bob"}); c3.put("/api/profile", json={"name": "Cy"}); c4.put("/api/profile", json={"name": "Di"})
        assert a.put("/api/meetups", json={**g, "text": "see me at http://x.io"}).status_code == 400
        assert a.put("/api/meetups", json={**g, "end_date": "2001-01-01"}).status_code == 400
        assert a.put("/api/meetups", json=g).status_code == 200
        assert a.put("/api/meetups", json={**g, "kind": "trade", "text": "Jordan rookies, Pokemon"}).status_code == 200
        assert b.put("/api/meetups", json=g).status_code == 200
        r = b.get("/api/meetups", params={"site": "cardcrawl.cloud", "show": "s1"}).json()
        assert r["going"] == 2 and r["trade"] == 1 and {p["name"] for p in r["people"]} == {"Alice", "Bob"}
        r = c3.get("/api/meetups", params={"site": "cardcrawl.cloud", "show": "s1"}).json()
        assert r["going"] == 2 and r["people"] is None                     # not going: counts only, no names
        aid = next(p["id"] for p in b.get("/api/meetups", params={"site": "cardcrawl.cloud", "show": "s1"}).json()["people"] if p["name"] == "Alice")
        for cl in (b, c3, c4):
            cl.put("/api/meetups", json=g); assert cl.post("/api/meetups/report", json={"id": aid}).status_code == 200
        assert b.get("/api/meetups", params={"site": "cardcrawl.cloud", "show": "s1"}).json()["going"] == 3   # Alice hidden after 3 reports
        assert a.delete("/api/meetups", params={"site": "cardcrawl.cloud", "show": "s1", "kind": "trade"}).status_code == 200

def test_feedback(caplog, monkeypatch):
    with TestClient(main.app) as c:
        assert c.post("/api/feedback", json={"message": "hi"}).status_code == 422          # too short
        assert c.post("/api/feedback", json={"message": "The date is wrong", "source": "cardcrawl.cloud"}).status_code == 200
        assert c.post("/api/feedback", json={"message": "spam spam", "website": "x"}).json() == {"ok": True}   # honeypot, not stored
        login(c, caplog, "fb@x.co")
        assert c.get("/api/admin/feedback").status_code == 403
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"fb@x.co"})
        msgs = [i["message"] for i in c.get("/api/admin/feedback").json()["items"]]
        assert "The date is wrong" in msgs and "spam spam" not in msgs
        assert c.get("/feedback").status_code == 200

def test_reminders(caplog, monkeypatch):
    sent = []
    monkeypatch.setattr(main, "send_mail", lambda to, subject, text: sent.append((to, subject, text)))
    with TestClient(main.app) as c:
        login(c, caplog, "rem@x.co")
        star = {"site": "cardcrawl.cloud", "name": "Soon Show", "date": "2027-03-10", "place": "Columbus, OH", "url": "https://cardcrawl.cloud/show/x"}
        far = {**star, "name": "Far Show", "date": "2027-09-01"}
        c.put("/api/stars/a", json=star); c.put("/api/stars/b", json=far)
        assert main.run_reminders("2027-03-05") == 0                 # not opted in
        assert c.put("/api/reminders", json={"enabled": True}).json() == {"enabled": True}
        assert main.run_reminders("2027-03-05") == 1 and "Soon Show" in sent[0][2] and "Far Show" not in sent[0][2]
        assert main.run_reminders("2027-03-06") == 0                 # already sent, never twice
        link = re.search(r"unsubscribe\?u=(\d+)&t=([\w-]+)", sent[0][2])
        assert c.post("/api/unsubscribe", data={"u": link.group(1), "t": "wrong"}).status_code == 400
        assert c.post("/api/unsubscribe", data={"u": link.group(1), "t": link.group(2)}).status_code == 200
        assert c.get("/api/reminders").json() == {"enabled": False}


def test_freshness(caplog, monkeypatch):
    import datetime as dt
    from api import freshness
    shows = [
        {"name": "A", "start_date": "2027-01-10", "city": "X", "state_abbrev": "IL", "source": "listing", "last_verified": "2026-12-01", "url": "https://a.test"},
        {"name": "B", "start_date": "2027-02-01", "city": "Y", "state_abbrev": "WI", "source": "seed", "last_verified": "2026-08-01", "url": "https://b.test"},
    ]
    r = freshness.analyze(shows, dt.date(2026, 12, 20))
    assert r["upcoming"] == 2 and r["unconfirmed"] == 1 and len(r["unconfirmed_soon"]) == 1 and len(r["stale"]) == 1 and "IL" not in r["states_empty"] and "TX" in r["states_empty"]
    monkeypatch.setattr(freshness, "fetch_shows", lambda base: shows)
    monkeypatch.setattr(freshness, "check", lambda u: "dead 404" if u == "https://b.test" else "ok")
    rep = freshness.run(dt.date(2026, 12, 20))
    assert "B" in freshness.to_text(rep) and "look dead" in freshness.to_text(rep)
    with TestClient(main.app) as c:
        assert c.get("/api/admin/freshness").status_code == 401
        login(c, caplog, "fr@x.co")
        assert c.get("/api/admin/freshness").status_code == 403
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"fr@x.co"})
        monkeypatch.setattr(freshness, "run", lambda **k: rep)
        main.run_freshness()
        d = c.get("/api/admin/freshness").json()
        assert d["ran"] and "CardCrawl" in d["report"]["sites"]


def test_robots_and_sitemap():
    with TestClient(main.app) as c:
        r = c.get("/robots.txt").text
        assert "Disallow: /admin" in r and "Sitemap:" in r
        assert "/about" in c.get("/sitemap.xml").text


def test_suggest_form():
    with TestClient(main.app) as client:
        _suggest(client)


def _suggest(client):
    r = client.post("/api/suggest", json={"name": "Test Card Show", "dates": "Mar 14, 2027", "place": "Springfield, IL", "link": "https://example.com/x", "source": "cardcrawl.cloud"})
    assert r.status_code == 200
    assert client.post("/api/suggest", json={"name": "Bad link", "dates": "Mar 14", "place": "Peoria, IL", "link": "javascript:alert(1)"}).status_code == 400
    assert client.post("/api/suggest", json={"name": "Bot", "dates": "x x x", "place": "y y y", "website": "spam"}).json() == {"ok": True}
    assert client.get("/api/admin/suggestions").status_code in (401, 403)
    assert client.get("/suggest").status_code == 200


def test_digest(caplog, monkeypatch):
    sent = []
    monkeypatch.setattr(main, "send_mail", lambda to, subj, text: sent.append((to, subj, text)))
    monkeypatch.setattr(main, "_weekend_shows", lambda z, r: [("cardcrawl.cloud", {"id": "x1", "name": "Test Show", "start_date": "2027-01-09", "end_date": "2027-01-10", "city": "Aurora", "state_abbrev": "IL", "distance_mi": 12.4, "source": "listing"})])
    with TestClient(main.app) as c:
        login(c, caplog, "dg@b.co")
        assert c.put("/api/digest", json={"enabled": True}).status_code == 400  # no ZIP yet
        c.put("/api/prefs", json={"zip": "60142", "radius": 50})
        assert c.put("/api/digest", json={"enabled": True}).json()["enabled"] is True
        assert main.run_digest() == 1 and main.run_digest() == 0  # once per week
        assert "[DATE NOT CONFIRMED]" in sent[-1][2] and "haven't confirmed" in sent[-1][2] and "k=digest" in sent[-1][2]
        m = re.search(r"unsubscribe\?u=(\d+)&t=([\w-]+)&k=digest", sent[-1][2])
        assert c.post("/api/unsubscribe", data={"u": m.group(1), "t": m.group(2), "k": "digest"}).status_code == 200
        assert c.get("/api/digest").json()["enabled"] is False
        assert c.post("/api/digest/preview").status_code == 200


def test_trip_validation():
    with TestClient(main.app) as c:
        assert c.get("/trip").status_code == 200
        assert c.get("/api/trip?zip=abc&date_from=2027-01-01&date_to=2027-01-05").status_code == 400
        assert c.get("/api/trip?zip=60142&date_from=2027-01-01&date_to=2028-06-01").status_code == 400
        assert c.get("/api/trip?zip=60142&date_from=nope&date_to=2027-01-05").status_code == 400


def test_hits_ingest_and_admin(monkeypatch):
    from api import main as m
    client = TestClient(m.app)
    monkeypatch.setattr(m, "HIT_KEY", "k" * 20)
    body = {"site": "cardcrawl", "day": "2026-12-06", "views": 5, "uniques": 3}
    assert client.post("/api/hits", json=body).status_code == 403
    assert client.post("/api/hits", json=body, headers={"x-hit-key": "wrong"}).status_code == 403
    assert client.post("/api/hits", json={**body, "site": "evil"}, headers={"x-hit-key": "k" * 20}).status_code == 400
    assert client.post("/api/hits", json=body, headers={"x-hit-key": "k" * 20}).status_code == 200
    assert client.post("/api/hits", json=body, headers={"x-hit-key": "k" * 20}).status_code == 200
    with m.db() as c:
        assert tuple(c.execute("SELECT views, uniques FROM hits WHERE site='cardcrawl'").fetchone()) == (10, 6)
    assert client.get("/api/admin/hits").status_code in (401, 403)


def test_visits(caplog):
    main._hits.clear()  # the suite logs in many times from one address
    v = {"site": "hauntings.cloud", "name": "Old Mill", "place": "Salem, MA", "url": "https://hauntings.cloud/place/abc", "lat": 42.5, "lon": -70.9}
    with TestClient(main.app) as c:
        login(c, caplog, "v@x.co")
        assert c.put("/api/visits/hauntings.cloud:abc", json=v).status_code == 200
        got = c.get("/api/visits").json()["visits"]
        assert got[0]["name"] == "Old Mill" and len(got[0]["visited"]) == 10 and got[0]["rating"] == 0
        # edit rating and note; a later bare "I went here" call keeps them
        assert c.put("/api/visits/hauntings.cloud:abc", json={**v, "rating": 4, "note": "Cold spot upstairs", "visited": "2026-10-31"}).status_code == 200
        assert c.put("/api/visits/hauntings.cloud:abc", json=v).status_code == 200
        g = c.get("/api/visits").json()["visits"][0]
        assert (g["rating"], g["note"], g["visited"]) == (4, "Cold spot upstairs", "2026-10-31")
        assert c.put("/api/visits/k", json={**v, "rating": 9}).status_code == 422
        assert c.put("/api/visits/k", json={**v, "visited": "yesterday"}).status_code == 422
        assert c.put("/api/visits/k", json={**v, "site": "evil.com"}).status_code == 400
        assert c.put("/api/visits/k", json={**v, "url": "javascript:x"}).status_code == 422
        with TestClient(main.app) as c2:  # another person sees none of it and cannot delete it
            login(c2, caplog, "w@x.co")
            assert c2.get("/api/visits").json()["visits"] == []
            assert c2.delete("/api/visits/hauntings.cloud:abc").status_code == 200
        assert len(c.get("/api/visits").json()["visits"]) == 1
        assert c.delete("/api/visits/hauntings.cloud:abc").status_code == 200
        assert c.get("/api/visits").json()["visits"] == []


def test_crawl_find_validation():
    with TestClient(main.app) as c:
        assert c.get("/api/crawl-find?site=evil.com&zip=43215").status_code == 400
        assert c.get("/api/crawl-find?site=cardcrawl.cloud&zip=abc").status_code == 400


def test_organize_page_is_served():
    with TestClient(main.app) as c:
        r = c.get("/organize")
        assert r.status_code == 200 and "Organize" in r.text and "text/x-cc-cards" in r.text


def test_every_served_page_is_copied_into_the_image():
    """The Dockerfile copies pages by name, so a page added to PAGES but not to the Dockerfile works locally and 500s when deployed."""
    from pathlib import Path
    docker = (Path(__file__).resolve().parent.parent / "Dockerfile").read_text()
    missing = sorted({f for f in main.PAGES.values() if f.split("/")[0].split(".")[0] not in docker})
    assert not missing, f"add to the Dockerfile COPY line: {missing}"


def test_price_lookup(caplog, monkeypatch):
    body = {"name": "Allen Iverson", "detail": "1996-97 Topps #171 RC", "cond": "BGS"}
    with TestClient(main.app) as c:
        assert c.post("/api/price", json=body).status_code == 401
        login(c, caplog, "pr@x.co")
        assert c.get("/api/me").json()["price"] is False
        assert c.post("/api/price", json=body).status_code == 503          # no token configured
        monkeypatch.setattr(main, "PRICE_API_TOKEN", "t" * 40)
        assert c.get("/api/me").json()["price"] is True
        seen = {}
        class R:
            def __init__(s, d): s.d = d
            def read(s): return json.dumps(s.d).encode()
        def fake(req, timeout=0):
            seen["url"] = req.full_url
            return R({"status": "success", "product-name": "Allen Iverson #171", "console-name": "Basketball Cards 1996 Topps", "loose-price": 1250, "graded-price": 4500, "manual-only-price": 0, "bgs-10-price": 99999})
        monkeypatch.setattr(main.urllib.request, "urlopen", fake)
        r = c.post("/api/price", json=body).json()
        assert r["found"] and [(p["label"], p["value"]) for p in r["prices"]] == [("Ungraded", 12.5), ("Grade 9", 45.0), ("BGS 10", 999.99)]
        assert "pr@x.co" not in seen["url"] and "Allen+Iverson+1996-97+Topps+%23171+RC" in seen["url"]   # only the card's words are sent
        monkeypatch.setattr(main.urllib.request, "urlopen", lambda *a, **k: R({"status": "success", "product-name": "Lebron James #UD-7", "console-name": "Basketball Cards 2004 Test", "loose-price": 599}))
        wrong = c.post("/api/price", json={"name": "Chevy Chase", "detail": "Fletch Custom Trading Card", "cond": "BGS"}).json()   # a loose search hit for a different player is refused
        assert wrong["found"] is False and "isn't this card" in wrong["message"] and "prices" not in wrong
        monkeypatch.setattr(main.urllib.request, "urlopen", lambda *a, **k: R({"status": "success", "product-name": "Allen Iverson #171", "console-name": "Basketball Cards 1999 Topps", "loose-price": 1250}))
        assert c.post("/api/price", json=body).json()["found"] is False   # right player, wrong year (1996-97 vs 1999)
        monkeypatch.setattr(main.urllib.request, "urlopen", lambda *a, **k: R({"status": "error", "error-message": "none"}))
        assert c.post("/api/price", json=body).json()["found"] is False
        def boom(*a, **k): raise OSError("net")
        monkeypatch.setattr(main.urllib.request, "urlopen", boom)
        assert c.post("/api/price", json=body).status_code == 502
        assert c.post("/api/price", json={"name": ""}).status_code == 422
        assert c.post("/api/price", json=body, headers={"origin": "https://evil.com"}).status_code == 403
        monkeypatch.setattr(main, "PRICE_PER_USER_DAY", 1)
        assert c.post("/api/price", json=body).status_code == 429
