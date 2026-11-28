"""Case File routes: time-stamp (verified before returned), verify-token, summary flag."""
import asyncio
import base64
import hashlib

import httpx
import pytest

from app import config
from app.routers import case as route


def client():
    from app.main import app
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")


async def post(path, body):
    async with client() as c:
        return await c.post(path, json=body)


@pytest.fixture
def fast_gate(monkeypatch):
    async def no_wait(*a, **k):
        return 0.0
    monkeypatch.setattr(route.tsa_gate, "wait", no_wait)


def test_timestamp_returns_a_verified_token(monkeypatch, freetsa, fast_gate):
    seen = {}

    async def fake_fetch(url, **kw):
        seen["url"], seen["body"] = url, kw.get("content")
        return {"status": 200, "content": freetsa["der"], "body": ""}
    monkeypatch.setattr(route, "safe_fetch", fake_fetch)
    monkeypatch.setattr(route.tsa, "build_request", lambda d: (freetsa["req"], freetsa["nonce"]))
    r = asyncio.run(post("/api/case/timestamp", {"manifest_sha256": freetsa["digest"].hex()}))
    assert r.status_code == 200
    j = r.json()
    assert j["verified"] is True and j["imprint_sha256"] == freetsa["digest"].hex()
    assert base64.b64decode(j["tsr_base64"]) == freetsa["der"]
    # Only the request built from the hash was sent: no case content.
    assert seen["url"] == config.TSA_URL and seen["body"] == freetsa["req"]


def test_a_token_that_does_not_verify_is_never_returned(monkeypatch, freetsa, fast_gate):
    async def fake_fetch(url, **kw):
        return {"status": 200, "content": freetsa["der"], "body": ""}
    monkeypatch.setattr(route, "safe_fetch", fake_fetch)
    monkeypatch.setattr(route.tsa, "build_request", lambda d: (freetsa["req"], freetsa["nonce"]))
    other = hashlib.sha256(b"a different manifest").hexdigest()
    r = asyncio.run(post("/api/case/timestamp", {"manifest_sha256": other}))
    assert r.status_code == 502
    assert "tsr_base64" not in r.json() and "No token was kept" in r.json()["detail"]


def test_tsa_down_is_an_error_without_a_token(monkeypatch, fast_gate):
    async def down(url, **kw):
        raise httpx.ConnectError("refused")
    monkeypatch.setattr(route, "safe_fetch", down)
    r = asyncio.run(post("/api/case/timestamp", {"manifest_sha256": "ab" * 32}))
    assert r.status_code == 502 and "no token" in r.json()["detail"]


@pytest.mark.parametrize("bad", ["", "xyz", "AB" * 31, "g" * 64, "ab" * 33])
def test_only_a_sha256_hex_is_accepted(bad, fast_gate):
    r = asyncio.run(post("/api/case/timestamp", {"manifest_sha256": bad}))
    assert r.status_code == 400


def test_timestamp_flag(monkeypatch):
    monkeypatch.setattr(config, "CASE_TIMESTAMP_ENABLED", False)
    r = asyncio.run(post("/api/case/timestamp", {"manifest_sha256": "ab" * 32}))
    assert r.status_code == 503


def test_verify_token_endpoint(freetsa):
    b64 = base64.b64encode(freetsa["der"]).decode()
    ok = asyncio.run(post("/api/case/verify-token", {"tsr_base64": b64, "manifest_sha256": freetsa["digest"].hex()}))
    assert ok.status_code == 200 and ok.json()["verified"] is True
    bad = asyncio.run(post("/api/case/verify-token", {"tsr_base64": b64, "manifest_sha256": "00" * 32}))
    assert bad.status_code == 422


def test_summary_is_off_by_default():
    assert config.LLM_CASE_SUMMARY_ENABLED is False
    r = asyncio.run(post("/api/case/summary", {"pins": [{"id": "P1", "data": {}}]}))
    assert r.status_code == 503


def test_summary_validates_pin_ids(monkeypatch):
    monkeypatch.setattr(config, "LLM_CASE_SUMMARY_ENABLED", True)
    r = asyncio.run(post("/api/case/summary", {"pins": [{"id": "<script>", "data": {}}]}))
    assert r.status_code == 400


def test_tsa_certs_are_served():
    async def get():
        async with client() as c:
            return await c.get("/api/case/tsa-certs")
    j = asyncio.run(get()).json()
    assert j["cacert_pem"].startswith("-----BEGIN CERTIFICATE-----") and j["tsa_url"] == config.TSA_URL
