"""v3.42.1: every request FalconEye sends to the RIPEstat Data API carries
sourceapp=falconeye (RIPE NCC asked for one identifier per project, 11 Dec 2026).

Two halves, so a new call site cannot slip past:

* static: no Python module under app/ other than app/ripestat.py spells out a
  RIPEstat data URL, and every engine function FalconEye calls that can reach
  RIPEstat is handed ``sourceapp``;
* dynamic: every tool path that reaches RIPEstat runs against a recording
  transport (httpx.AsyncClient.send is replaced, so the engine's own client is
  caught too) and every stat.ripe.net request it sends must carry
  sourceapp=falconeye. No test reaches the network.
"""
import asyncio
import os
import re
import sqlite3
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

from app import ripestat  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "app"

CANNED = {
    "network-info": {"data": {"asns": ["13335"], "prefix": "1.1.1.0/24"}},
    "as-overview": {"data": {"holder": "CLOUDFLARENET - Cloudflare, Inc."}},
    "maxmind-geo-lite": {"data": {"located_resources": [{"resource": "1.1.1.1", "locations": [
        {"country": "AU", "city": "Sydney", "latitude": -33.86, "longitude": 151.2,
         "resources": ["1.1.1.0/24"], "covered_percentage": 100}]}]}},
    "announced-prefixes": {"data": {"prefixes": [{"prefix": "1.1.1.0/24"}]}},
    "asn-neighbours": {"data": {"neighbours": [{"asn": 174, "type": "left", "power": 5}]}},
}


# ------------------------------------------------------------------ static ---

def test_the_identifier_is_falconeye_and_valid_for_the_data_api():
    assert ripestat.SOURCEAPP == "falconeye"
    assert re.fullmatch(r"[A-Za-z0-9_-]+", ripestat.SOURCEAPP)


@pytest.mark.parametrize("resource", ["1.1.1.1", "AS13335", "2001:db8::/32"])
def test_params_always_carry_sourceapp_and_extras_cannot_drop_it(resource):
    assert ripestat.params(resource)["sourceapp"] == "falconeye"
    assert ripestat.params(resource, sourceapp="other")["sourceapp"] == "falconeye"
    assert ripestat.params(resource, min_peers_seeing=3) == {
        "resource": resource, "min_peers_seeing": 3, "sourceapp": "falconeye"}


def test_url_rejects_anything_but_a_data_call_name():
    assert ripestat.url("network-info") == "https://stat.ripe.net/data/network-info/data.json"
    for bad in ("../x", "network-info?x=1", "", "NETWORK INFO"):
        with pytest.raises(ValueError):
            ripestat.url(bad)


def test_no_module_but_app_ripestat_builds_a_ripestat_data_url():
    offenders = []
    for path in APP.rglob("*"):
        if path.suffix not in (".py", ".js", ".html", ".sh") or path == APP / "ripestat.py":
            continue
        text = path.read_text(errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            if re.search(r"stat\.ripe\.net/data\b", line):
                offenders.append(f"{path.relative_to(ROOT)}:{n}")
    assert offenders == [], "build RIPEstat URLs with app.ripestat.url/params: " + ", ".join(offenders)


# engine functions that reach RIPEstat and take a sourceapp keyword
_ENGINE_RIPESTAT_CALLS = re.compile(
    r"\b(?:_engine|geo|_geo|whereami)\.(ip_geolocate|public_ip|where_am_i|origin_asn)\s*\(|\bRipeStat\s*\(")


def test_every_engine_call_that_reaches_ripestat_passes_sourceapp():
    found = []
    for path in APP.rglob("*.py"):
        text = path.read_text()
        for m in _ENGINE_RIPESTAT_CALLS.finditer(text):
            # the call's argument list: up to the matching close paren
            depth, i = 0, m.end() - 1
            while i < len(text):
                depth += {"(": 1, ")": -1}.get(text[i], 0)
                if depth == 0:
                    break
                i += 1
            args = text[m.end():i]
            if "def " in text[max(0, m.start() - 10):m.start()]:
                continue
            found.append(path.name)
            assert "sourceapp=ripestat_api.SOURCEAPP" in args, f"{path.relative_to(ROOT)}: {m.group(0)}{args})"
    assert "geo.py" in found, "the Route Map fallback geolocation call was not found"


# ----------------------------------------------------------------- dynamic ---

@pytest.fixture
def recorder(monkeypatch):
    sent = []

    async def send(self, request, *args, **kwargs):
        sent.append(request)
        parts = urlsplit(str(request.url))
        if parts.hostname == "stat.ripe.net":
            call = parts.path.split("/")[2]
            return httpx.Response(200, json={"status": "ok", **CANNED.get(call, {"data": {}})}, request=request)
        return httpx.Response(404, request=request)

    monkeypatch.setattr(httpx.AsyncClient, "send", send)
    return sent


def _ripestat_requests(sent):
    return [r for r in sent if r.url.host == "stat.ripe.net"]


def _assert_all_identified(sent, expect_calls):
    reqs = _ripestat_requests(sent)
    calls = {r.url.path.split("/")[2] for r in reqs}
    assert expect_calls <= calls, f"expected {expect_calls}, sent {calls}"
    for r in reqs:
        q = parse_qs(urlsplit(str(r.url)).query)
        assert q.get("sourceapp") == ["falconeye"], str(r.url)
    return reqs


def _asn_db():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE asn_intel_cache (cache_key TEXT PRIMARY KEY, response_json TEXT, "
               "fetched_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
    return db


def test_ip_intel(recorder):
    from app.routers import ip_intel

    async def go():
        async with httpx.AsyncClient() as c:
            return await ip_intel.fetch_ripestat(c, "1.1.1.1")
    assert asyncio.run(go())["asn"] == "13335"
    _assert_all_identified(recorder, {"network-info", "as-overview", "maxmind-geo-lite"})


def test_asn_intel_core_and_routing(recorder):
    from app.ip_sources import asn_intel

    async def go():
        async with httpx.AsyncClient() as c:
            core = await asn_intel.fetch(c, _asn_db(), "1.1.1.1")
            routing = await asn_intel.fetch_routing(c, _asn_db(), 13335)
            return core, routing
    core, routing = asyncio.run(go())
    assert core.get("available") and routing.get("available")
    _assert_all_identified(recorder, {"network-info", "as-overview", "announced-prefixes", "asn-neighbours"})


def test_domain_intel_network(recorder):
    from app.routers import domain_intel

    async def go():
        async with httpx.AsyncClient() as c:
            return await domain_intel.fetch_network(c, "1.1.1.1")
    assert asyncio.run(go())["asn_holder"]
    _assert_all_identified(recorder, {"network-info", "as-overview"})


def test_email_header_relay_enrichment(recorder, monkeypatch):
    from app.routers import email_header

    async def no_ptr(ip):
        return None
    monkeypatch.setattr(email_header, "_lookup_reverse_dns", no_ptr)
    out = asyncio.run(email_header._enrich_ip("1.1.1.1"))
    assert out["asn"] == "13335" and out["country"] == "AU"
    _assert_all_identified(recorder, {"network-info", "maxmind-geo-lite"})


def test_route_map_fallback_geolocation_through_the_engine(recorder):
    from app.routemap import geo
    # conftest points DB-IP at an empty directory, so the address goes to RIPEstat
    records = asyncio.run(geo.ip_db()(["1.1.1.1"]))
    assert records["1.1.1.1"]["provider"] == "ripestat"
    _assert_all_identified(recorder, {"maxmind-geo-lite"})


def test_route_map_origin_picker_and_probe_selection(recorder):
    from app.routemap import routes
    asn, country = asyncio.run(routes._client_network("1.1.1.1"))
    assert asn == 13335 and country == "AU"
    _assert_all_identified(recorder, {"network-info", "maxmind-geo-lite"})


def test_nothing_about_the_visitor_goes_with_the_request(recorder):
    """The query is the resource and the identifier, nothing else."""
    from app.routers import ip_intel

    async def go():
        async with httpx.AsyncClient() as c:
            await ip_intel.fetch_ripestat(c, "1.1.1.1")
    asyncio.run(go())
    for r in _ripestat_requests(recorder):
        assert set(parse_qs(urlsplit(str(r.url)).query)) == {"resource", "sourceapp"}
        assert "cookie" not in {k.lower() for k in r.headers}


# ------------------------------------------- v3.42.2: Attack Surface ASN ---

def _clear_asn_cache():
    from app.ip_sources import asn_intel
    db = asn_intel.open_cache() if hasattr(asn_intel, "open_cache") else None
    if db is None:
        import sqlite3 as _s
        from app.config import DB_PATH
        db = _s.connect(DB_PATH)
    db.execute("DELETE FROM asn_intel_cache")
    db.commit()
    db.close()


def test_attack_surface_discovery_carries_the_as_overview_and_prefixes(recorder, monkeypatch):
    """Up to v3.42.1 discovery passed no cache database, the cache read raised,
    and the result was always 'RIPEstat did not return routing context'."""
    from app.asm import discovery

    async def first_ip(domain):
        return "1.1.1.1"
    monkeypatch.setattr(discovery, "_first_resolved_ip", first_ip)
    _clear_asn_cache()
    asn = asyncio.run(discovery.discover("example.com"))["asn"]
    assert asn.get("available") is True, asn
    assert asn["asn"] == 13335 and asn["name"] == "CLOUDFLARENET"
    assert asn["description"] == "Cloudflare, Inc."
    assert asn["prefixes"]["count"] == 1 and asn["prefixes"]["list"]
    _assert_all_identified(recorder, {"network-info", "as-overview", "announced-prefixes"})


def test_the_asn_lookup_without_a_cache_still_returns_everything(recorder):
    """No cache connection means no cache, never a lost AS overview."""
    from app.ip_sources import asn_intel

    async def go():
        async with httpx.AsyncClient() as c:
            return await asn_intel.fetch(c, None, "1.1.1.1")
    core = asyncio.run(go())
    assert core.get("available") is True and core["name"] == "CLOUDFLARENET"
    assert core["prefixes"]["count"] == 1
    _assert_all_identified(recorder, {"network-info", "as-overview", "announced-prefixes"})


def test_phishing_hunt_hosting_asn_lookup(recorder):
    """Phishing Hunt asks only network-info, for the hosting AS number it
    clusters candidates by; it carries the identifier too."""
    from app.ip_sources import asn_intel

    async def go():
        async with httpx.AsyncClient() as c:
            return await asn_intel.fetch_network_info(c, "1.1.1.1")
    assert asyncio.run(go()) == (13335, "1.1.1.0/24")
    _assert_all_identified(recorder, {"network-info"})


def test_attack_surface_status_and_summary_name_the_as():
    """The RIPEstat row of an answered run says which AS, its holder, the
    covering prefix and the announced prefix count; text only, renderers escape."""
    from app.asm import report
    disc = {"sources": {}, "asn": {"available": True, "asn": 13335, "name": "CLOUDFLARENET",
                                   "description": "<script>alert(1)</script>",
                                   "covering_prefix": "1.1.1.0/24",
                                   "prefixes": {"count": 1234, "list": [], "truncated": True}}}
    status, _ = report.asm_source_status(disc)
    ripe = next(s for s in status if s["source"] == "RIPEstat")
    assert ripe["status"] == "answered"
    assert ripe["note"] == "AS13335, <script>alert(1)</script>, prefix 1.1.1.0/24, 1,234 announced prefixes"
    assert report._asn_brief(disc["asn"])["announced_prefixes"] == 1234
    # both renderers escape the note
    app_js = (ROOT / "app" / "static" / "app.js").read_text()
    assert "escapeHtml(s.note)" in app_js
    pdf = (ROOT / "app" / "pdf" / "report.py").read_text()
    assert '_esc(s["note"])' in pdf
