"""The local part of an email address never reaches a lookup, a log, the cache or
the response; a consumer mailbox makes no outbound call at all."""
import asyncio
import json
import logging
import sqlite3

import pytest

from app import config
from app.counterparty import sources as srcmod
from app.counterparty import verdict as V
from app.routers import counterparty as route

from .conftest import load_fixture

LOCAL = "very.private.person+invoices"


@pytest.fixture
def no_network(monkeypatch):
    """Every outbound path fails the test if touched."""
    import httpx

    calls = []

    def boom(*a, **k):
        calls.append(a[:2])
        raise AssertionError("outbound call attempted")

    async def aboom(*a, **k):
        boom(*a, **k)

    monkeypatch.setattr(httpx.AsyncClient, "send", aboom)
    monkeypatch.setattr(srcmod, "safe_fetch", aboom)
    monkeypatch.setattr(srcmod.LiveSources, "__init__", lambda self: boom("LiveSources"))
    monkeypatch.setattr(srcmod, "_dns_sync", lambda d: boom("dns", d))
    return calls


@pytest.mark.parametrize("raw", ["gmail.com", "someone.private@gmail.com", f"{LOCAL}@GMAIL.com"])
def test_consumer_mailbox_makes_zero_outbound_calls(no_network, raw):
    status, body = asyncio.run(route.run(raw, "203.0.113.9"))
    assert status == 200
    assert body["verdict"] == V.CONSUMER and body["lookups"] == 0
    assert body["sentences"][0]["text"] == ("This is a personal mailbox at Gmail. There is no "
                                            "organisation domain to check.")
    assert no_network == []
    assert LOCAL.lower() not in json.dumps(body).lower()


def test_consumer_mailbox_does_not_count_against_the_limit(no_network):
    ip = "203.0.113.77"
    for _ in range(config.COUNTERPARTY_PER_DAY + 3):
        status, _ = asyncio.run(route.run("x@gmail.com", ip))
        assert status == 200


def test_local_part_never_reaches_sources_logs_cache_or_response(monkeypatch, caplog):
    fx = load_fixture("horsies.net")
    seen = []

    class Spy(srcmod.FixtureSources):
        def __getattr__(self, name):
            fn = super().__getattr__(name)

            async def wrapped(*args, **kw):
                seen.append(repr(args))
                return await fn(*args, **kw)
            return wrapped

    monkeypatch.setattr(route, "LiveSources", lambda: Spy(fx["tape"]))
    caplog.set_level(logging.DEBUG)
    status, body = asyncio.run(route.run(f"{LOCAL}@horsies.net", "203.0.113.10", refresh=True))
    assert status == 200 and body["domain"] == "horsies.net"
    assert seen and all(LOCAL not in s for s in seen)
    assert LOCAL not in caplog.text
    assert LOCAL not in json.dumps(body)
    conn = sqlite3.connect(config.DB_PATH)
    rows = conn.execute("SELECT domain_hash, response_json FROM counterparty_cache").fetchall()
    conn.close()
    assert rows and all(LOCAL not in r[0] and LOCAL not in r[1] for r in rows)
    # The cache key is a keyed hash, not the domain.
    assert all(r[0].startswith("h1:") for r in rows)


def test_invalid_input_is_a_400_with_no_lookup(no_network):
    status, body = asyncio.run(route.run("com.ph", "203.0.113.11"))
    assert status == 400 and "public suffix" in body["detail"]
    assert no_network == []
