"""v3.40.2 item 3: RIPEstat gets one retry, on transient failures only."""
import asyncio

import httpx

from app.routers import domain_intel as D


class FakeClient:
    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    async def get(self, url, params=None, timeout=None, headers=None):
        self.calls.append((url, dict(params or {})))
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return httpx.Response(step[0], json=step[1], request=httpx.Request("GET", url))


def run(client, endpoint="network-info", resource="1.1.1.1"):
    return asyncio.run(D.ripestat_get(client, endpoint, resource, delay=0))


def test_timeout_then_answer_is_retried_once():
    c = FakeClient([httpx.ReadTimeout(""), (200, {"data": {}})])
    r = run(c)
    assert r is not None and r.status_code == 200
    assert len(c.calls) == 2


def test_two_timeouts_give_none_after_two_attempts():
    c = FakeClient([httpx.ReadTimeout(""), httpx.ConnectTimeout("")])
    assert run(c) is None
    assert len(c.calls) == 2


def test_rate_limit_and_server_errors_are_retried():
    for status in (429, 503):
        c = FakeClient([(status, {}), (200, {"data": {}})])
        assert run(c).status_code == 200 and len(c.calls) == 2


def test_a_definitive_answer_is_not_retried():
    c = FakeClient([(404, {})])
    assert run(c).status_code == 404 and len(c.calls) == 1


def test_sourceapp_is_sent():
    c = FakeClient([(200, {"data": {}})])
    run(c)
    assert c.calls[0][1] == {"resource": "1.1.1.1", "sourceapp": "falconeye"}


def test_fetch_network_survives_one_timeout(monkeypatch):
    monkeypatch.setattr(D, "RIPESTAT_RETRY_DELAY", 0)
    c = FakeClient([httpx.ReadTimeout(""), (200, {"data": {"asns": ["13335"], "prefix": "1.1.1.0/24"}}),
                    (200, {"data": {"holder": "CLOUDFLARENET"}})])
    net = asyncio.run(D.fetch_network(c, "1.1.1.1"))
    assert net["asn"] == "13335" and net["asn_holder"] == "CLOUDFLARENET"
