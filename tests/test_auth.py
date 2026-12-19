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

def c_volunteering_page_ok():
    page = open("volunteering.html").read()
    coll = open("collection.html").read()
    return ('name="robots" content="noindex' in page and "neighborly.help" in page
            and coll.count('!== "neighborly.help"') >= 3)           # volunteer entries are kept out of My collection and My crawls


def test_neighborly_site_can_star_and_record_a_volunteer_visit(caplog):
    with TestClient(main.app) as c:
        login(c, caplog, "nbvol@x.co")
        tok = c.post("/api/connect", json={"site": "neighborly.help"}).json()
        assert tok["return_to"].startswith("https://neighborly.help/#cc_token=")
        hd = {"Authorization": "Bearer " + tok["token"]}
        with TestClient(main.app) as f:
            star = {"site": "neighborly.help", "name": "Second Harvest Food Bank", "place": "New Orleans, LA", "url": "https://neighborly.help/org/second-harvest-food-bank"}
            assert f.put("/api/stars/neighborly.help:second-harvest", json=star, headers=hd).status_code == 200
            visit = {**star, "visited": "2026-12-05", "rating": 0, "note": "Volunteered 3 h. Sorted cans."}
            assert f.put("/api/visits/neighborly.help:second-harvest", json=visit, headers=hd).status_code == 200
            assert f.put("/api/visits/neighborly.help:x", json={**visit, "site": "evil.example"}, headers=hd).status_code == 400
            pre = f.options("/api/stars", headers={"Origin": "https://neighborly.help", "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
            assert pre.headers.get("access-control-allow-origin") == "https://neighborly.help" and "access-control-allow-credentials" not in pre.headers
        assert any(v["site"] == "neighborly.help" and "3 h" in v["note"] for v in c.get("/api/visits").json()["visits"])
    assert "neighborly" not in open("index.html").read().lower()                   # the public front door still never mentions it
    assert c_volunteering_page_ok()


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


def test_neighborly_panel_is_admin_only_and_off_by_default(caplog, monkeypatch):
    import datetime as dt
    from api import neighborly
    sent = []
    monkeypatch.setattr(main, "send_mail", lambda to, subj, text: sent.append((to, subj)))
    st = {"built": "2026-10-01", "orgs": 10, "verified": 2, "by_category": {"food": 4}, "by_state": {"LA": 10}}
    monkeypatch.setattr(neighborly, "fetch_status", lambda base, today=None: {"ok": True, "status": st, "age_days": 60, "due": True})
    with TestClient(main.app) as c:
        assert c.get("/api/admin/neighborly").status_code == 401
        login(c, caplog, "nb@x.co")
        assert c.get("/api/admin/neighborly").status_code == 403
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"nb@x.co"})
        monkeypatch.setattr(main, "NEIGHBORLY_URL", "")
        assert c.get("/api/admin/neighborly").json() == {"configured": False}
        monkeypatch.setattr(main, "NEIGHBORLY_URL", "https://neighborly.example")
        d = c.get("/api/admin/neighborly").json()
        assert d["configured"] and d["ok"] and d["due"] and d["status"]["orgs"] == 10
        main.run_neighborly_check(); main.run_neighborly_check()
        assert sent == [("nb@x.co", "Neighborly data is due for a rebuild")]   # one reminder, not two
    # the public front door never mentions it
    assert "neighborly" not in open("index.html").read().lower()


def test_neighborly_fetch_status_rules(monkeypatch):
    import datetime as dt
    from api import neighborly
    assert neighborly.fetch_status("http://evil.example")["ok"] is False   # https only (localhost excepted)
    class R:
        def read(self, n): return b'{"built": "2026-12-01", "orgs": 5}'
    monkeypatch.setattr(neighborly.urllib.request, "urlopen", lambda *a, **k: R())
    r = neighborly.fetch_status("https://n.example", dt.date(2026, 12, 11))
    assert r["ok"] and r["age_days"] == 10 and r["due"] is False
    assert neighborly.fetch_status("https://n.example", dt.date(2027, 1, 15))["due"] is True


def test_journal_panel_is_admin_only_off_by_default_and_passes_totals_only(caplog, monkeypatch):
    from api import journal
    seen = {}
    def fake(base, token):
        seen["args"] = (base, token)
        return {"ok": True, "summary": {"entries": 3, "hours_total": 7.5, "entries_this_year": 3, "hours_this_year": 7.5, "last_entry": "2026-12-01", "groups": 2}}
    monkeypatch.setattr(journal, "fetch_summary", fake)
    with TestClient(main.app) as c:
        assert c.get("/api/admin/journal").status_code == 401
        login(c, caplog, "jr@x.co")
        assert c.get("/api/admin/journal").status_code == 403
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"jr@x.co"})
        monkeypatch.setattr(main, "JOURNAL_URL", "")
        assert c.get("/api/admin/journal").json() == {"configured": False}
        monkeypatch.setattr(main, "JOURNAL_URL", "https://journal.example")
        assert c.get("/api/admin/journal").json() == {"configured": False}          # a URL without a token is still off
        monkeypatch.setattr(main, "JOURNAL_STATUS_TOKEN", "tok")
        d = c.get("/api/admin/journal").json()
        assert d["configured"] and d["ok"] and d["summary"]["hours_total"] == 7.5 and seen["args"] == ("https://journal.example", "tok")
        assert "tok" not in str(d)
    assert "journal" not in open("index.html").read().lower()


def test_journal_client_passes_only_known_totals_and_needs_https(monkeypatch):
    from api import journal
    import io
    assert journal.fetch_summary("http://evil.example", "t")["ok"] is False
    class R(io.BytesIO): pass
    monkeypatch.setattr(journal.urllib.request, "urlopen", lambda req, timeout=0: R(b'{"entries":1,"hours_total":2,"notes":"SECRET","org":"x"}'))
    r = journal.fetch_summary("https://j.example", "t")
    assert r["ok"] and "SECRET" not in str(r) and r["summary"]["entries"] == 1


def test_volunteering_page_is_served_and_not_in_robots_allow_list():
    with TestClient(main.app) as c:
        r = c.get("/volunteering")
        assert r.status_code == 200 and "My volunteering" in r.text
        assert "Disallow: /volunteering" in c.get("/robots.txt").text


def _two_sites(c, caplog, email):
    login(c, caplog, email)
    nb = {"Authorization": "Bearer " + c.post("/api/connect", json={"site": "neighborly.help"}).json()["token"]}
    cc = {"Authorization": "Bearer " + c.post("/api/connect", json={"site": "cardcrawl.cloud"}).json()["token"]}
    return nb, cc


def test_site_token_cannot_reach_account_or_other_endpoints(caplog):
    with TestClient(main.app) as c:
        nb, cc = _two_sites(c, caplog, "tok1@x.co")
        with TestClient(main.app) as f:
            for method, path in [("delete", "/api/account"), ("post", "/api/auth/logout-all"), ("get", "/api/connections"), ("post", "/api/connect"),
                                 ("get", "/api/photos/1"), ("get", "/api/passkeys"), ("get", "/api/digest"), ("post", "/api/sync")]:
                r = getattr(f, method)(path, headers=nb, **({"json": {"site": "cardcrawl.cloud"}} if path == "/api/connect" else {}))
                assert r.status_code in (403, 422) and not (r.status_code == 200), path
            assert f.post("/api/connect", json={"site": "cardcrawl.cloud"}, headers=nb).status_code == 403       # cannot mint tokens for other sites
            assert f.post("/api/sync", json={}, headers=nb).status_code == 403
            assert f.get("/api/prefs", headers=nb).status_code == 403            # Neighborly has no business with crawler preferences
            assert f.get("/api/prefs", headers=cc).status_code == 200            # older crawler sites keep what they use
            assert f.delete("/api/account", headers=cc).status_code == 403
        assert c.get("/api/me").status_code == 200                               # the account is untouched


def test_site_token_only_writes_and_reads_its_own_sites_entries(caplog):
    with TestClient(main.app) as c:
        nb, cc = _two_sites(c, caplog, "tok2@x.co")
        star = {"site": "neighborly.help", "name": "Pantry", "url": "https://neighborly.help/org/p"}
        with TestClient(main.app) as f:
            assert f.put("/api/stars/neighborly.help:p", json=star, headers=nb).status_code == 200
            assert f.put("/api/stars/x1", json={**star, "site": "cardcrawl.cloud"}, headers=nb).status_code == 403     # cannot write for another site
            assert f.put("/api/stars/card1", json={**star, "site": "cardcrawl.cloud", "name": "A show"}, headers=cc).status_code == 200
            assert f.put("/api/stars/card1", json={**star, "site": "neighborly.help"}, headers=nb).status_code == 403   # cannot take over another site's key
            assert f.delete("/api/stars/card1", headers=nb).status_code == 403
            assert [s["key"] for s in f.get("/api/stars", headers=nb).json()["stars"]] == ["neighborly.help:p"]        # sees only its own
            visit = {**star, "visited": "2026-12-05", "note": "Volunteered 2 h."}
            assert f.put("/api/visits/neighborly.help:p", json=visit, headers=nb).status_code == 200
            assert f.put("/api/visits/cc1", json={**visit, "site": "cardcrawl.cloud"}, headers=cc).status_code == 200
            assert [v["key"] for v in f.get("/api/visits", headers=nb).json()["visits"]] == ["neighborly.help:p"]
            assert f.delete("/api/visits/cc1", headers=nb).status_code == 403
        assert {s["key"] for s in c.get("/api/stars").json()["stars"]} == {"neighborly.help:p", "card1"}           # the hub itself sees everything


def test_disconnecting_really_revokes_the_token(caplog):
    with TestClient(main.app) as c:
        nb, cc = _two_sites(c, caplog, "tok3@x.co")
        with TestClient(main.app) as f:
            assert f.get("/api/stars", headers=nb).status_code == 200
            assert f.post("/api/disconnect", headers=nb).status_code == 200
            assert f.get("/api/stars", headers=nb).status_code == 401              # revoked on the hub, not just forgotten by the site
            assert f.get("/api/stars", headers=cc).status_code == 200              # the other site is untouched
            assert f.delete("/api/connections/cardcrawl.cloud", headers=cc).status_code == 403   # a site cannot revoke through another route
        assert c.delete("/api/connections/cardcrawl.cloud").status_code == 200    # the signed-in hub can
        with TestClient(main.app) as f:
            assert f.get("/api/stars", headers=cc).status_code == 401


def test_token_lifetimes_are_per_site(caplog):
    import sqlite3
    with TestClient(main.app) as c:
        login(c, caplog, "tok4@x.co")
        c.post("/api/connect", json={"site": "neighborly.help"}); c.post("/api/connect", json={"site": "cardcrawl.cloud"})
        with main.db() as d:
            rows = {r["site"]: r["expires"] - r["created"] for r in d.execute("SELECT site, expires, created FROM api_tokens")}
        assert rows["neighborly.help"] == 90 * 86400 and rows["cardcrawl.cloud"] == 365 * 86400


def test_feedback_accepts_connected_sites_but_not_strangers():
    with TestClient(main.app) as c:
        body = {"message": "Listing: Pantry (x1)\nProblem: Phone is wrong", "contact": "", "source": "neighborly.help", "website": ""}
        assert c.post("/api/feedback", json=body, headers={"Origin": "https://neighborly.help"}).status_code == 200
        assert c.post("/api/feedback", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
        assert c.post("/api/feedback", json={**body, "website": "spam"}, headers={"Origin": "https://neighborly.help"}).json() == {"ok": True}   # honeypot
        with main.db() as d:
            assert d.execute("SELECT COUNT(*) FROM feedback WHERE source='neighborly.help'").fetchone()[0] == 1
        pre = c.options("/api/feedback", headers={"Origin": "https://neighborly.help", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"})
        assert pre.headers.get("access-control-allow-origin") == "https://neighborly.help"


def test_volunteering_back_link_only_trusts_our_own_sites():
    page = open("volunteering.html").read()
    assert 'id="back"' in page and "SITE_BACK" in page and "hasOwnProperty" in page
    assert "https://neighborly.help/log" in page and "from=" not in page.replace("?from=", "")      # it reads ?from= but never copies it into a link
    assert "location.href = from" not in page and "href = from" not in page


def test_my_volunteering_is_not_in_the_main_navigation():
    assert "volunteering" not in open("index.html").read().lower()                            # front page: no link at all
    top = open("collection.html").read().split('<nav class="tnav"')[1].split("</nav>")[0]
    assert "volunteering" not in top.lower()                                                    # not in the top menu either
    assert "View on the hub" in open("collection.html").read()                                  # reachable from Linked crawlers


# ---- Neighborly's own sign-in address (account.neighborly.help) ----
AL = {"host": "account.neighborly.help"}


def test_alias_serves_only_the_neighborly_sign_in_pages():
    with TestClient(main.app, base_url="https://account.neighborly.help") as c:
        page = c.get("/connect?site=neighborly.help")
        assert page.status_code == 200 and "Neighborly" in page.text and "Collect &amp; Crawl" in page.text     # branded, and says who runs it
        assert "collectandcrawl.cloud" not in page.text and "Connect a crawler" not in page.text
        for path in ["/admin", "/collection.html", "/volunteering", "/api/stars", "/api/visits", "/api/passkeys", "/api/account", "/api/digest", "/privacy", "/terms", "/trip"]:
            assert c.get(path).status_code == 404, path
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "https://neighborly.help/"
    with TestClient(main.app) as c:
        assert "Connect a crawler" in c.get("/connect").text                                                       # the main address is unchanged


def test_alias_sign_in_uses_its_own_address_everywhere(caplog):
    with TestClient(main.app, base_url="https://account.neighborly.help") as c:
        with caplog.at_level(logging.WARNING, logger="hub"):
            assert c.post("/api/auth/request", json={"email": "al1@x.co"}, headers={"origin": "https://account.neighborly.help"}).status_code == 200
        link = re.findall(r"(https://[^\s]+/auth/verify\?token=[\w-]+)", caplog.text)[-1]
        assert link.startswith("https://account.neighborly.help/auth/verify?token=")                              # the emailed link stays on the new address
        tok = link.split("token=")[1]
        v = c.get("/auth/verify?token=" + tok)
        assert "Neighborly" in v.text and "Neighborly accounts are run by Collect" in v.text
        r = c.post("/api/auth/verify", data={"token": tok}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/connect?site=neighborly.help"
        cookie = r.headers["set-cookie"].lower()
        assert "domain=" not in cookie and "httponly" in cookie and "secure" in cookie                              # host-only: not shared with collectandcrawl.cloud
        assert c.get("/api/me").json()["email"] == "al1@x.co"
        j = c.post("/api/connect", json={"site": "neighborly.help"}, headers={"origin": "https://account.neighborly.help"}).json()
        assert j["return_to"].startswith("https://neighborly.help/#cc_token=")
        assert c.post("/api/connect", json={"site": "cardcrawl.cloud"}, headers={"origin": "https://account.neighborly.help"}).status_code == 403   # only Neighborly from here


def test_alias_rejects_other_origins_and_a_forged_host_cannot_change_links(caplog):
    with TestClient(main.app, base_url="https://account.neighborly.help") as c:
        assert c.post("/api/auth/request", json={"email": "al2@x.co"}, headers={"origin": "https://evil.example"}).status_code == 403
        assert c.post("/api/auth/request", json={"email": "al2@x.co"}, headers={"origin": "https://collectandcrawl.cloud"}).status_code == 403
    with TestClient(main.app, base_url="https://evil.example") as c:
        with caplog.at_level(logging.WARNING, logger="hub"):
            c.post("/api/auth/request", json={"email": "al3@x.co"}, headers={"origin": main.SITE_URL})
        link = re.findall(r"(https?://[^\s]+/auth/verify\?token=[\w-]+)", caplog.text)[-1]
        assert link.startswith(main.SITE_URL + "/auth/verify")                                                      # an unlisted Host never reaches an email link


def test_main_address_sign_in_is_unchanged(caplog):
    with TestClient(main.app) as c:
        with caplog.at_level(logging.WARNING, logger="hub"):
            c.post("/api/auth/request", json={"email": "al4@x.co"})
        tok = re.findall(r"token=([\w-]+)", caplog.text)[-1]
        r = c.post("/api/auth/verify", data={"token": tok}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/collection.html?signedin=1"
        assert c.post("/api/connect", json={"site": "cardcrawl.cloud"}).status_code == 200


def test_admin_page_has_no_volunteering_tab():
    page = open("admin.html").read()
    assert "tab-journal" not in page and "p-journal" not in page and "journalPanel" not in page and "Volunteering" not in page
    assert "tab-neighborly" in page                                                 # the Neighborly data tab stays


def test_neighborly_hits_use_their_own_key(monkeypatch):
    from api import main as m
    client = TestClient(m.app)
    monkeypatch.setattr(m, "HIT_KEY", "k" * 20)
    monkeypatch.setattr(m, "HIT_KEY_NEIGHBORLY", "n" * 20)
    nb = {"site": "neighborly", "day": "2026-12-06", "views": 4, "uniques": 2, "dims": {"device": {"mobile": 4}}}
    assert client.post("/api/hits", json=nb, headers={"x-hit-key": "k" * 20}).status_code == 403  # the shared key cannot write Neighborly
    assert client.post("/api/hits", json=nb, headers={"x-hit-key": "n" * 20}).status_code == 200
    other = {**nb, "site": "cardcrawl"}
    assert client.post("/api/hits", json=other, headers={"x-hit-key": "n" * 20}).status_code == 403  # and its key writes nothing else
    monkeypatch.setattr(m, "HIT_KEY_NEIGHBORLY", "")
    assert client.post("/api/hits", json=nb, headers={"x-hit-key": ""}).status_code == 403


def test_neighborly_plans_and_gifts_sync_without_photos(caplog):
    with TestClient(main.app) as c:
        nb, cc = _two_sites(c, caplog, "nlog@x.co")
        with TestClient(main.app) as f:
            plan = {"orgId": "second-harvest", "org": "Second Harvest", "day": "2027-01-10", "time": "09:00", "hours": 2, "note": ""}
            gift = {"day": "2026-12-01", "org": "Food bank", "kind": "money", "amount": 25, "note": "", "photos": ["abc123"]}
            assert f.put("/api/nlog/plan/p1", json={"data": plan}, headers=nb).status_code == 200
            shift = {"day": "2026-12-03", "org": "Food bank", "hours": 3, "what": "", "notes": "n" * 1500}
            assert f.put("/api/nlog/shift/s1", json={"data": shift}, headers=nb).status_code == 200
            assert f.get("/api/nlog", headers=nb).json()["shifts"][0]["hours"] == 3
            assert f.put("/api/nlog/gift/g1", json={"data": gift}, headers=nb).status_code == 200
            got = f.get("/api/nlog", headers=nb).json()
            assert got["plans"][0]["id"] == "p1" and got["gifts"][0]["amount"] == 25
            assert "photos" not in got["gifts"][0]                                # receipt photos never leave the device
            tax = {"day": "2026-12-05", "org": "Food bank", "kind": "mileage", "amount": 1.4, "miles": 10, "ein": "12-3456789", "benefit": 5, "ack": True, "note": ""}
            assert f.put("/api/nlog/gift/g2", json={"data": tax}, headers=nb).status_code == 200
            g2 = [g for g in f.get("/api/nlog", headers=nb).json()["gifts"] if g["id"] == "g2"][0]
            assert (g2["miles"], g2["ein"], g2["benefit"], g2["ack"]) == (10, "12-3456789", 5, True)   # tax fields round-trip
            assert f.put("/api/nlog/shift/s2", json={"data": dict(shift, miles=20)}, headers=nb).status_code == 200
            assert [s for s in f.get("/api/nlog", headers=nb).json()["shifts"] if s["id"] == "s2"][0]["miles"] == 20
            assert f.put("/api/nlog/visit/v1", json={"data": plan}, headers=nb).status_code == 400   # help visits are not a kind
            assert f.put("/api/nlog/gift/big", json={"data": {"note": "x" * 5000}}, headers=nb).status_code == 413
            assert f.get("/api/nlog", headers=cc).status_code == 403              # other crawler tokens cannot read it
            assert f.delete("/api/nlog/plan/p1", headers=nb).status_code == 200
            after = f.get("/api/nlog", headers=nb).json()
            assert after["plans"] == [] and after["gone"] == [{"kind": "plan", "id": "p1"}]       # other devices learn it was deleted
            assert f.put("/api/nlog/plan/p1", json={"data": plan}, headers=nb).status_code == 409   # and a stale device cannot bring it back
        assert c.get("/api/nlog").json()["gifts"][0]["id"] == "g1"                 # the signed-in account sees it too


def test_connecting_a_second_device_keeps_the_first_connected(caplog):
    with TestClient(main.app) as c:
        login(c, caplog, "devices@x.co")
        toks = [c.post("/api/connect", json={"site": "neighborly.help"}).json()["token"] for _ in range(6)]
        with TestClient(main.app) as f:
            ok = lambda t: f.get("/api/nlog", headers={"Authorization": "Bearer " + t}).status_code
            assert [ok(t) for t in toks] == [401, 200, 200, 200, 200, 200]     # five devices stay connected; the oldest drops
            assert f.post("/api/disconnect", headers={"Authorization": "Bearer " + toks[1]}).status_code == 200
            assert [ok(t) for t in toks[1:]] == [401, 200, 200, 200, 200]      # one device disconnecting leaves the others


def _alias_request(c, caplog, email):
    with caplog.at_level(logging.WARNING, logger="hub"):
        assert c.post("/api/auth/request", json={"email": email}, headers={"origin": "https://account.neighborly.help"}).status_code == 200
    return re.findall(r"code (\d{6})", caplog.text)[-1]


def test_neighborly_code_sign_in_for_the_app(caplog):
    with TestClient(main.app, base_url="https://account.neighborly.help") as c:
        code = _alias_request(c, caplog, "code1@x.co")
        o = {"origin": "https://account.neighborly.help"}
        assert c.post("/api/auth/code", json={"email": "code1@x.co", "code": "000000" if code != "000000" else "111111"}, headers=o).status_code == 400
        spaced = code[:3] + " " + code[3:]                                                       # a pasted "123 456" works
        r = c.post("/api/auth/code", json={"email": "Code1@x.co", "code": spaced}, headers=o)
        assert r.status_code == 200 and "httponly" in r.headers["set-cookie"].lower() and "secure" in r.headers["set-cookie"].lower() and "domain=" not in r.headers["set-cookie"].lower()
        assert c.get("/api/me").json()["email"] == "code1@x.co"
        j = c.post("/api/connect", json={"site": "neighborly.help"}, headers=o).json()
        assert j["return_to"].startswith("https://neighborly.help/#cc_token=")                   # the app's own web view receives the token
        assert c.post("/api/auth/code", json={"email": "code1@x.co", "code": code}, headers=o).status_code == 400   # a code works once


def test_neighborly_code_is_cancelled_after_five_wrong_tries(caplog):
    with TestClient(main.app, base_url="https://account.neighborly.help") as c:
        code = _alias_request(c, caplog, "code2@x.co")
        o = {"origin": "https://account.neighborly.help"}
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            assert c.post("/api/auth/code", json={"email": "code2@x.co", "code": wrong}, headers=o).status_code == 400
        assert c.post("/api/auth/code", json={"email": "code2@x.co", "code": code}, headers=o).status_code == 400   # the right code no longer works
        assert c.post("/api/auth/code", json={"email": "code2@x.co", "code": code}, headers={"origin": "https://evil.example"}).status_code == 403
        assert c.post("/api/auth/code", json={"email": "nobody@x.co", "code": "123456"}, headers=o).status_code == 400   # same answer for an unknown email


def test_ios_app_signs_in_with_a_code_on_the_main_address(caplog):
    _fresh()
    with TestClient(main.app) as c:                                                              # the native app sends no Origin header
        with caplog.at_level(logging.WARNING, logger="hub"):
            assert c.post("/api/auth/request", json={"email": "app1@x.co"}).status_code == 200
        tail = caplog.text.split("app1@x.co")[-1]
        code = re.findall(r"code (\d{6})", tail)[-1]
        assert re.search(r"http://testserver/auth/verify\?token=", tail)                        # the link still comes too, for a computer
        assert c.post("/api/auth/code", json={"email": "app1@x.co", "code": code}, headers={"origin": "https://evil.example"}).status_code == 403
        r = c.post("/api/auth/code", json={"email": "app1@x.co", "code": code})
        assert r.status_code == 200 and "httponly" in r.headers["set-cookie"].lower() and "domain=" not in r.headers["set-cookie"].lower()
        assert c.get("/api/me").json()["email"] == "app1@x.co"
        assert c.post("/api/auth/code", json={"email": "app1@x.co", "code": code}).status_code == 400   # works once


# ───────────── paid plan: free accounts keep up to FREE_ITEM_CAP items ─────────────
def _fresh():
    main._hits.clear()  # the suite logs in many times from one address

def _put(c, ids, t=1):
    return c.post("/api/sync", json={"since": 0, "items": [{"id": i, "updated": t, "data": {"name": i}} for i in ids]})

def _set_plan(email, plan):
    with main.db() as d:
        d.execute("UPDATE users SET plan=? WHERE email=?", (plan, email))

def test_free_cap_at_the_limit_and_over(caplog, monkeypatch):
    _fresh()
    monkeypatch.setattr(main, "FREE_ITEM_CAP", 3)
    with TestClient(main.app) as c:
        login(c, caplog, "free1@x.co")
        me = c.get("/api/me").json()
        assert me["plan"] == "free" and me["cap"] == 3 and me["count"] == 0
        r = _put(c, ["a1", "a2", "a3"]).json()
        assert r["rejected"] == [] and r["count"] == 3
        r = _put(c, ["a4"]).json()                       # over the limit: skipped, not an error
        assert r["rejected"] == ["a4"] and "Upgrade" in r["message"] and r["count"] == 3
        assert "a4" not in {i["id"] for i in c.post("/api/sync", json={"since": 0}).json()["items"]}
        r = c.post("/api/sync", json={"items": [{"id": "a1", "updated": 9, "data": {"name": "edited"}}]}).json()   # edits still work
        assert r["rejected"] == []
        r = c.post("/api/sync", json={"items": [{"id": "a2", "updated": 9, "deleted": True}, {"id": "a5", "updated": 9, "data": {"name": "n"}}]}).json()
        assert r["rejected"] == [] and r["count"] == 3      # a delete frees a slot in the same batch
        assert c.get("/api/me").json()["count"] == 3
        r = c.post("/api/sync", json={"items": [{"id": "log_1", "updated": 9, "data": {"kind": "show"}}]}).json()     # show logs are not collection items
        assert r["rejected"] == []

def test_over_the_cap_keeps_everything(caplog, monkeypatch):
    _fresh()
    with TestClient(main.app) as c:
        login(c, caplog, "paid1@x.co")
        _set_plan("paid1@x.co", "paid")
        assert c.get("/api/me").json()["cap"] is None
        assert _put(c, ["p%d" % i for i in range(20)]).json()["rejected"] == []
        _set_plan("paid1@x.co", "free")                   # downgrade: nothing is hidden or deleted
        r = _put(c, ["p20"], t=2).json()
        assert r["rejected"] == ["p20"]
        got = c.post("/api/sync", json={"since": 0}).json()["items"]
        assert len([i for i in got if not i["deleted"]]) == 20
        assert c.post("/api/sync", json={"items": [{"id": "p0", "updated": 9, "data": {"name": "kept"}}]}).json()["rejected"] == []

def test_paid_user_has_no_cap(caplog, monkeypatch):
    _fresh()
    monkeypatch.setattr(main, "FREE_ITEM_CAP", 2)
    with TestClient(main.app) as c:
        login(c, caplog, "paid2@x.co")
        _set_plan("paid2@x.co", "paid")
        r = _put(c, ["q%d" % i for i in range(10)]).json()
        assert r["rejected"] == [] and r["count"] == 10 and r["plan"] == "paid"

def test_only_an_admin_session_can_set_a_plan_and_a_token_cannot(caplog, monkeypatch):
    _fresh()
    with TestClient(main.app) as c, TestClient(main.app) as owner:
        login(c, caplog, "user1@x.co")
        origin = {"origin": "http://testserver"}
        assert c.post("/api/admin/plan", json={"email": "user1@x.co", "plan": "paid"}, headers=origin).status_code == 403   # not an admin
        assert c.get("/api/me").json()["plan"] == "free"
        tok = c.post("/api/connect", json={"site": "neighborly.help"}, headers=origin).json()["token"]
        with TestClient(main.app) as t:
            h = {"authorization": "Bearer " + tok}
            assert t.post("/api/admin/plan", json={"email": "user1@x.co", "plan": "paid"}, headers=h).status_code == 403
            assert t.put("/api/stars/neighborly.help:1", json={"site": "neighborly.help", "name": "x", "plan": "paid"}, headers=h).status_code in (200, 422)
            assert t.get("/api/me", headers=h).status_code == 403
        assert c.get("/api/me").json()["plan"] == "free"
        monkeypatch.setattr(main, "ADMIN_EMAILS", {"boss@x.co"})
        login(owner, caplog, "boss@x.co")
        assert owner.post("/api/admin/plan", json={"email": "user1@x.co", "plan": "gold"}, headers=origin).status_code == 400
        assert owner.post("/api/admin/plan", json={"email": "nobody@x.co", "plan": "paid"}, headers=origin).status_code == 404
        assert owner.post("/api/admin/plan", json={"email": "USER1@x.co", "plan": "paid"}, headers=origin).status_code == 200
        assert c.get("/api/me").json()["plan"] == "paid"
        otok = owner.post("/api/connect", json={"site": "cardcrawl.cloud"}, headers=origin).json()["token"]      # even the admin's own site token cannot
        with TestClient(main.app) as t2:
            assert t2.post("/api/admin/plan", json={"email": "user1@x.co", "plan": "free"}, headers={"authorization": "Bearer " + otok, **origin}).status_code == 403
        assert c.get("/api/me").json()["plan"] == "paid"


def test_collection_page_asks_for_an_account_and_shows_the_limit_and_admin_has_the_plan_box():
    main._hits.clear()
    with TestClient(main.app) as c:
        page = c.get("/collection.html").text
        assert 'class="so"' in page and "Create a free account to start your collection" in page and "Upgrade to add more" in page
        assert "/api/admin/plan" in open(os.path.join(os.path.dirname(main.__file__), "..", "admin.html")).read()
        home = c.get("/").text.lower()
        assert "neighborly" not in home and "volunteer-journal" not in home


def test_location_allowed_for_our_own_pages_only():
    """Plan a trip's "How close am I?" reads the position in the browser; embedded or third-party frames still get none."""
    with TestClient(main.app) as c:
        pp = c.get("/trip").headers["Permissions-Policy"]
    assert "geolocation=(self)" in pp and "microphone=()" in pp
