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
