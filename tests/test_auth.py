import os, re, tempfile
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
        assert c.get("/api/prefs").json() == {"zip": "43215", "radius": 100}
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
