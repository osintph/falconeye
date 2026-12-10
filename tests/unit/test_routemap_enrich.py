"""What v3.42.0 adds to every Route Map result, through the real /analyze route:
ASNs from DB-IP ASN, the AS path, countries, loss, anycast, the physics floor,
the database months, the credits and the sources, and that each new field
survives hostile values and a failing source without breaking the result.

The page escapes what it shows (tests/unit/test_routemap_escaping.py); here the
server must hand every value back as plain, bounded, typed JSON and never let
a database or an enrichment failure cost the user the placed route.
"""
import os
import pathlib

import pytest

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

from fastapi.testclient import TestClient  # noqa: E402
from routemap_engine.offline import AsnRecord  # noqa: E402

from app.main import app  # noqa: E402
from app.routemap import dbip, enrich, geo, hoiho  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "routemap"
HEISE = (FIXTURES / "heise_traceroute.txt").read_text()
MANILA = {"origin_lat": 14.6, "origin_lon": 121.0}

HOSTILE = [
    "<script>alert(1)</script>",
    "\" onmouseover=\"alert(1)\" x=\"",
    "javascript:alert(document.cookie)",
    "Plus.line\n<img src=x onerror=alert(1)>\r\x00\x1b[31m",
    "A" * 10_000,
]


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    import sqlite3

    from app.config import DB_PATH
    conn = sqlite3.connect(DB_PATH)
    try:
        conn.execute("DELETE FROM routemap_analyze_rl")
        conn.commit()
    except sqlite3.OperationalError:
        pass
    finally:
        conn.close()

    async def no_hoiho(hostnames):
        return {}, None

    async def no_ip(addresses):
        return {}

    monkeypatch.setattr(hoiho, "lookup", no_hoiho)
    monkeypatch.setattr(geo, "ip_geolocate", no_ip)


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


class City:
    """A DB-IP City stand-in: every public address in Frankfurt, named *place*."""
    def __init__(self, place="Frankfurt am Main", cc="DE"):
        self.place, self.cc = place, cc

    async def __call__(self, addresses):
        from routemap_engine.offline import _public
        return {a: {"lat": 50.11, "lon": 8.68, "city": self.place, "cc": self.cc, "provider": "dbip"}
                for a in addresses if _public(a)}


class Asn:
    def __init__(self, org="Plus.line AG", network="82.98.96.0/19", asn=12306):
        self.org, self.network, self.asn = org, network, asn

    def lookup(self, addr):
        from routemap_engine.offline import _public
        return AsnRecord(self.asn, self.org, self.network) if _public(addr) else None


def _with(monkeypatch, city=None, asn=None, months=("2026-12", "2026-12")):
    monkeypatch.setattr(dbip, "reader", lambda kind: city if kind == "city" else asn)
    monkeypatch.setattr(dbip, "status", lambda: {"city": months[0] if city else None,
                                                  "asn": months[1] if asn else None})


def _analyse(client):
    r = client.post("/api/routemap/analyze", json={"trace_text": HEISE, **MANILA})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/json")
    return r.json()


def test_the_new_fields_with_both_databases(client, monkeypatch):
    _with(monkeypatch, City(), Asn())
    body = _analyse(client)
    hops = {h["hop"]: h for h in body["hops"]}
    assert hops[15]["ip_provider"] == "dbip" and hops[15]["place"].startswith("Frankfurt")
    assert hops[15]["asn"] == 12306 and hops[15]["as_org"] == "Plus.line AG"
    assert hops[15]["as_network"] == "82.98.96.0/19"
    assert "asn" not in hops[1], "a documentation-range hop must never get an ASN"
    for h in body["hops"]:
        if h.get("distance_km") is not None:
            assert h["rtt_floor_ms"] == round(h["distance_km"] / 100, 1)
        else:
            assert h["rtt_floor_ms"] is None
    assert body["as_path"] and body["as_path"][0]["asn"] == 12306
    assert [c["cc"] for c in body["countries"]][-1] == "DE"
    assert isinstance(body["loss"], dict) and "text" in body["loss"]
    assert body["databases"] == {"city": "2026-12", "asn": "2026-12"}
    assert body["attribution"] == [dbip.ATTRIBUTION, dbip.GEONAMES_ATTRIBUTION]
    assert "IP Geolocation by DB-IP" in body["attribution"][0]
    assert "GeoNames" in body["attribution"][1] and "CC BY 3.0" in body["attribution"][1]
    assert "DB-IP Lite City 2026-12" in body["sources"]


def test_without_any_database_the_result_is_as_before_plus_empty_extras(client):
    body = _analyse(client)
    assert body["databases"] == {"city": None, "asn": None}
    assert body["attribution"] == []
    assert body["as_path"] == [] and all("asn" not in h for h in body["hops"])
    assert body["hops"] and "loss" in body and "countries" in body


@pytest.mark.parametrize("value", HOSTILE, ids=["script", "attribute", "js-url", "newline-markup", "10k"])
def test_hostile_database_values_come_back_as_bounded_plain_strings(client, monkeypatch, value):
    _with(monkeypatch, City(place=value, cc="DE"), Asn(org=value, network=value))
    body = _analyse(client)
    for h in body["hops"]:
        if "asn" in h:
            assert isinstance(h["asn"], int)
            assert len(h["as_org"]) <= enrich.MAX_ORG
            assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in h["as_org"])
            assert h["as_network"] is None, "a non-network range must be dropped, not passed on"
    for p in body["as_path"]:
        assert len(p["org"]) <= enrich.MAX_ORG and isinstance(p["asn"], int)
    # The place is the engine's; the server returns it as a JSON string, never markup.
    placed = [h for h in body["hops"] if h.get("ip_provider") == "dbip"]
    assert placed and all(isinstance(h["place"], str) for h in placed)


@pytest.mark.parametrize("asn", ["AS<script>", None, "12306; DROP"])
def test_a_non_numeric_asn_is_dropped(client, monkeypatch, asn):
    class Weird(Asn):
        def lookup(self, addr):
            rec = super().lookup(addr)
            if rec:
                object.__setattr__(rec, "asn", asn)
            return rec
    _with(monkeypatch, None, Weird())
    body = _analyse(client)
    assert all(isinstance(h.get("asn", 0), int) for h in body["hops"])


def test_a_failing_asn_database_never_breaks_the_result(client, monkeypatch):
    class Broken:
        def lookup(self, addr):
            raise OSError("the file went away")
    _with(monkeypatch, None, Broken())
    body = _analyse(client)
    assert body["hops"] and all("asn" not in h for h in body["hops"])


def test_a_failing_summary_never_breaks_the_result(client, monkeypatch):
    def boom(route, *a, **k):
        raise RuntimeError("engine change")
    monkeypatch.setattr(enrich.osint, "as_path", boom)
    body = _analyse(client)
    assert body["hops"] and body["as_path"] == [] and body["countries"] == []


def test_the_anycast_line_is_the_engines_own_sentence():
    hops = [{"hop": 1, "min_rtt_ms": 3.0, "source": "ip-db"},
            {"hop": 2, "min_rtt_ms": 4.0, "source": "anycast",
             "reason": "likely anycast, served from near Singapore"}]
    assert enrich._anycast(hops) == "likely anycast, served from near Singapore"
    assert enrich._anycast(hops[:1]) is None


def test_capabilities_report_the_databases(client, monkeypatch):
    _with(monkeypatch, City(), None)
    body = client.get("/api/routemap/capabilities").json()
    assert body["databases"] == {"city": "2026-12", "asn": None}
    assert dbip.ATTRIBUTION in body["attribution"]


def test_the_origin_guess_uses_the_city_file_first(monkeypatch):
    asked = []

    async def ripestat(addresses):
        asked.extend(addresses)
        return {}
    monkeypatch.setattr(geo, "ip_geolocate", ripestat)
    _with(monkeypatch, City(), None)
    monkeypatch.setattr("app.utils.client_ip.is_trusted_proxy", lambda peer: True)
    fronted = TestClient(app, client=("173.245.48.1", 44321))
    body = fronted.get("/api/routemap/origin-guess", headers={"CF-Connecting-IP": "8.8.4.4"}).json()
    assert body["available"] is True and body["cc"] == "DE"
    assert asked == [], "RIPEstat was asked for an address the City file answered"
