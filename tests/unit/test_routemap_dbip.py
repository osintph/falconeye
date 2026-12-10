"""DB-IP Lite on this server (v3.42.0): the download checks, the reader, and
that a missing or broken database never breaks a trace.

Nothing here reaches db-ip.com, RIPEstat or CAIDA: downloads go to an
httpx.MockTransport and MaxMind files are faked at maxminddb.open_database, so
every check can be made to fail on purpose.
"""
import asyncio
import datetime as dt
import gzip
import os
import pathlib

import httpx
import pytest

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

from app.routemap import dbip, dbip_fetch, enrich, geo  # noqa: E402

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)
GOOD_ANSWERS = {
    "city": {"8.8.8.8": {"country": {"iso_code": "US"}}, "1.1.1.1": {"country": {"iso_code": "AU"}}},
    "asn": {"8.8.8.8": {"autonomous_system_number": 15169}, "1.1.1.1": {"autonomous_system_number": 13335}},
}
TYPES = {"city": "DBIP-City-Lite", "asn": "DBIP-ASN-Lite (compat=GeoLite2-ASN)"}


class FakeMeta:
    def __init__(self, dtype, built):
        self.database_type = dtype
        self.build_epoch = int(built.timestamp())


class FakeDb:
    def __init__(self, kind, dtype=None, built=None, answers=None):
        self.meta = FakeMeta(dtype or TYPES[kind], built or NOW - dt.timedelta(days=9))
        self.answers = GOOD_ANSWERS[kind] if answers is None else answers
        self.closed = False

    def metadata(self):
        return self.meta

    def get(self, addr):
        return self.answers.get(addr)

    def close(self):
        self.closed = True


def _fake_open(monkeypatch, factory):
    import maxminddb
    monkeypatch.setattr(maxminddb, "open_database", lambda path, *a, **k: factory(pathlib.Path(path)))


def _kind_of(path):
    return "city" if "city" in path.name else "asn"


def _server(files, seen=None):
    """A MockTransport serving {url: bytes | int status | ("redirect", url)}."""
    def handler(request):
        url = str(request.url)
        if seen is not None:
            seen.append(url)
        hit = files.get(url, 404)
        if isinstance(hit, int):
            return httpx.Response(hit)
        if isinstance(hit, tuple):
            return httpx.Response(302, headers={"location": hit[1]})
        return httpx.Response(200, content=hit)
    return httpx.Client(transport=httpx.MockTransport(handler))


def _url(kind, month):
    return dbip_fetch.URL.format(kind=kind, month=month)


def _gz(payload=b"fake mmdb bytes " * 64):
    return gzip.compress(payload)


# ---------------------------------------------------------------- months ---

def test_this_month_then_last_month():
    assert dbip_fetch.months(NOW) == ["2026-12", "2026-11"]
    assert dbip_fetch.months(dt.datetime(2027, 1, 2, tzinfo=dt.timezone.utc)) == ["2027-01", "2026-12"]


# ------------------------------------------------------------- the checks ---

def test_a_good_month_is_installed_and_the_oldest_pruned(tmp_path, monkeypatch):
    _fake_open(monkeypatch, lambda p: FakeDb(_kind_of(p)))
    for month in ("2026-09", "2026-10"):
        for kind in ("city", "asn"):
            (tmp_path / f"dbip-{kind}-lite-{month}.mmdb").write_bytes(b"old")
    files = {_url(k, "2026-12"): _gz() for k in ("city", "asn")}
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 0
    names = sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith("."))
    assert names == ["dbip-asn-lite-2026-10.mmdb", "dbip-asn-lite-2026-12.mmdb",
                     "dbip-city-lite-2026-10.mmdb", "dbip-city-lite-2026-12.mmdb"]
    assert oct(os.stat(tmp_path / "dbip-city-lite-2026-12.mmdb").st_mode & 0o777) == "0o644"
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".part")]


def test_a_current_month_is_not_downloaded_again(tmp_path, monkeypatch):
    for kind in ("city", "asn"):
        (tmp_path / f"dbip-{kind}-lite-2026-12.mmdb").write_bytes(b"x")
    seen = []
    assert dbip_fetch.run(client=_server({}, seen), where=tmp_path, now=NOW) == 0
    assert seen == []


def test_this_month_not_published_yet_takes_last_month(tmp_path, monkeypatch):
    _fake_open(monkeypatch, lambda p: FakeDb(_kind_of(p)))
    files = {_url(k, "2026-11"): _gz() for k in ("city", "asn")}
    seen = []
    assert dbip_fetch.run(client=_server(files, seen), where=tmp_path, now=NOW) == 0
    assert (tmp_path / "dbip-city-lite-2026-11.mmdb").exists()
    assert _url("city", "2026-12") in seen


@pytest.mark.parametrize("why, factory, payload", [
    ("wrong database type", lambda p: FakeDb(_kind_of(p), dtype="GeoLite2-City"), None),
    ("stale build", lambda p: FakeDb(_kind_of(p), built=NOW - dt.timedelta(days=200)), None),
    ("future build", lambda p: FakeDb(_kind_of(p), built=NOW + dt.timedelta(days=30)), None),
    ("known address answers wrong", lambda p: FakeDb(_kind_of(p), answers={}), None),
    ("not a MaxMind file", "raise", None),
    ("truncated gzip", lambda p: FakeDb(_kind_of(p)), "truncated"),
    ("not gzip at all", lambda p: FakeDb(_kind_of(p)), "plain"),
])
def test_a_bad_file_is_refused_and_the_installed_one_kept(tmp_path, monkeypatch, why, factory, payload):
    if factory == "raise":
        def factory(p):
            raise ValueError("Error looking for metadata marker")
    _fake_open(monkeypatch, factory)
    for kind in ("city", "asn"):
        (tmp_path / f"dbip-{kind}-lite-2026-10.mmdb").write_bytes(b"good old month")
    body = _gz()
    if payload == "truncated":
        body = body[: len(body) // 2]
    elif payload == "plain":
        body = b"<html>not a database</html>"
    files = {_url(k, "2026-12"): body for k in ("city", "asn")}
    # Kept: the run still ends with a usable file of each kind, so it exits 0.
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 0, why
    assert not (tmp_path / "dbip-city-lite-2026-12.mmdb").exists(), why
    assert (tmp_path / "dbip-city-lite-2026-10.mmdb").read_bytes() == b"good old month", why
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".part")], why


def test_no_file_at_all_exits_1(tmp_path, monkeypatch):
    assert dbip_fetch.run(client=_server({}), where=tmp_path, now=NOW) == 1


def test_a_server_error_exits_1_when_nothing_is_installed(tmp_path):
    files = {_url(k, "2026-12"): 503 for k in ("city", "asn")}
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 1


def test_size_ceilings(tmp_path, monkeypatch):
    _fake_open(monkeypatch, lambda p: FakeDb(_kind_of(p)))
    monkeypatch.setattr(dbip_fetch, "MAX_PACKED_BYTES", 100)
    files = {_url(k, "2026-12"): _gz(os.urandom(4000)) for k in ("city", "asn")}
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 1
    monkeypatch.setattr(dbip_fetch, "MAX_PACKED_BYTES", 10_000_000)
    monkeypatch.setattr(dbip_fetch, "MAX_UNPACKED_BYTES", 1000)
    files = {_url(k, "2026-12"): _gz(b"\0" * 50_000) for k in ("city", "asn")}
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 1
    assert not list(tmp_path.glob("dbip-*.mmdb"))


@pytest.mark.parametrize("target", [
    "http://download.db-ip.com/free/x.mmdb.gz",
    "https://evil.example/db-ip.com/x.mmdb.gz",
    "https://db-ip.com.evil.example/x.mmdb.gz",
])
def test_a_redirect_off_db_ip_over_https_is_refused(tmp_path, monkeypatch, target):
    _fake_open(monkeypatch, lambda p: FakeDb(_kind_of(p)))
    seen = []
    files = {_url(k, "2026-12"): ("redirect", target) for k in ("city", "asn")}
    files[target] = _gz()
    assert dbip_fetch.run(client=_server(files, seen), where=tmp_path, now=NOW) == 1
    assert target not in seen


def test_a_redirect_within_db_ip_is_followed(tmp_path, monkeypatch):
    _fake_open(monkeypatch, lambda p: FakeDb(_kind_of(p)))
    files = {}
    for k in ("city", "asn"):
        mirror = f"https://mirror.db-ip.com/{k}.mmdb.gz"
        files[_url(k, "2026-12")] = ("redirect", mirror)
        files[mirror] = _gz()
    assert dbip_fetch.run(client=_server(files), where=tmp_path, now=NOW) == 0
    assert (tmp_path / "dbip-asn-lite-2026-12.mmdb").exists()


def test_disabled_does_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(dbip_fetch, "ROUTEMAP_DBIP_ENABLED", False)
    seen = []
    assert dbip_fetch.run(client=_server({}, seen), where=tmp_path, now=NOW) == 0
    assert seen == [] and not list(tmp_path.iterdir())


def test_the_checks_match_the_real_files_when_present():
    """Against real DB-IP files, when a developer machine has them (the desktop
    app's data folder). Skipped elsewhere; the fakes above cover the logic."""
    folder = pathlib.Path.home() / "Library" / "Application Support" / "routemap" / "data"
    found = {k: dbip.installed(k, folder) for k in ("city", "asn")}
    if not all(found.values()):
        pytest.skip("no real DB-IP files on this machine")
    for kind, files in found.items():
        month, path = files[0]
        built = dbip_fetch.verify(path, kind, now=dt.datetime.strptime(month, "%Y-%m").replace(
            day=20, tzinfo=dt.timezone.utc))
        assert built.startswith(month[:4])


# ------------------------------------------------------------- the reader ---

class FakeReader:
    opened = []

    def __init__(self, path):
        if pathlib.Path(path).read_bytes() == b"broken":
            raise ValueError("damaged")
        FakeReader.opened.append(pathlib.Path(path).name)
        self.path = str(path)

    async def __call__(self, addresses):
        return {}

    def lookup(self, addr):
        return None


@pytest.fixture
def dbdir(tmp_path, monkeypatch):
    monkeypatch.setattr(dbip, "ROUTEMAP_DBIP_DIR", str(tmp_path))
    monkeypatch.setattr(dbip, "_reader_class", lambda kind: FakeReader)
    FakeReader.opened = []
    dbip._reset_for_tests()
    return tmp_path


def test_the_newest_month_is_opened_once_and_a_new_month_picked_up(dbdir):
    (dbdir / "dbip-city-lite-2026-11.mmdb").write_bytes(b"x")
    (dbdir / "dbip-city-lite-2026-10.mmdb").write_bytes(b"x")
    (dbdir / "dbip-city-lite-2026-13.mmdb").write_bytes(b"x")    # not a month
    (dbdir / "notes.txt").write_bytes(b"x")
    assert dbip.reader("city").path.endswith("2026-11.mmdb")
    dbip.reader("city")
    assert FakeReader.opened == ["dbip-city-lite-2026-11.mmdb"]
    (dbdir / "dbip-city-lite-2026-12.mmdb").write_bytes(b"x")
    assert dbip.reader("city").path.endswith("2026-12.mmdb")
    assert dbip.status() == {"city": "2026-12", "asn": None}


def test_status_names_the_months_before_any_trace(dbdir):
    """Reported by the first local run: capabilities said no database was
    installed until a trace had opened one."""
    (dbdir / "dbip-city-lite-2026-11.mmdb").write_bytes(b"x")
    (dbdir / "dbip-asn-lite-2026-10.mmdb").write_bytes(b"x")
    assert dbip.status() == {"city": "2026-11", "asn": "2026-10"}


def test_a_broken_new_month_keeps_the_open_one(dbdir):
    (dbdir / "dbip-city-lite-2026-11.mmdb").write_bytes(b"x")
    first = dbip.reader("city")
    (dbdir / "dbip-city-lite-2026-12.mmdb").write_bytes(b"broken")
    assert dbip.reader("city") is first
    assert dbip.reader("city") is first          # not retried on every trace


def test_no_directory_or_disabled_is_no_reader(dbdir, monkeypatch):
    assert dbip.reader("city") is None and dbip.status() == {"city": None, "asn": None}
    (dbdir / "dbip-asn-lite-2026-11.mmdb").write_bytes(b"x")
    monkeypatch.setattr(dbip, "ROUTEMAP_DBIP_ENABLED", False)
    assert dbip.reader("asn") is None


# --------------------------------------------------------- the two tiers ---

async def _ripestat_is_asked_only_for_what_the_city_file_does_not_know(monkeypatch):
    asked = []

    class City:
        async def __call__(self, addresses):
            return {"5.56.18.114": {"lat": 49.05, "lon": 12.07, "city": "Lappersdorf", "cc": "DE",
                                    "provider": "dbip"}}

    async def ripestat(addresses):
        asked.extend(addresses)
        return {a: {"lat": 50.0, "lon": 8.0, "city": None, "cc": "DE"} for a in addresses}

    monkeypatch.setattr(dbip, "reader", lambda kind: City() if kind == "city" else None)
    monkeypatch.setattr(geo, "ip_geolocate", ripestat)
    found = await geo.ip_db()(["5.56.18.114", "212.19.61.13"])
    assert asked == ["212.19.61.13"]
    assert found["5.56.18.114"]["provider"] == "dbip"
    assert found["212.19.61.13"]["provider"] == "ripestat"


async def _without_a_city_file_every_address_goes_to_ripestat_as_before(monkeypatch):
    asked = []

    async def ripestat(addresses):
        asked.extend(addresses)
        return {}

    monkeypatch.setattr(geo, "ip_geolocate", ripestat)
    await geo.ip_db()(["5.56.18.114", "212.19.61.13"])
    assert asked == ["5.56.18.114", "212.19.61.13"]


async def _a_city_file_that_fails_mid_lookup_falls_back_and_never_raises(monkeypatch):
    class Exploding:
        async def __call__(self, addresses):
            raise OSError("file vanished")

    async def ripestat(addresses):
        return {a: {"lat": 1.0, "lon": 1.0, "city": None, "cc": "XX"} for a in addresses}

    monkeypatch.setattr(dbip, "reader", lambda kind: Exploding() if kind == "city" else None)
    monkeypatch.setattr(geo, "ip_geolocate", ripestat)
    # The engine's per-source budget and error handling own this: the trace
    # comes back placed or unplaced, never as an exception.
    from routemap_engine import analyse
    route = await analyse("traceroute to x (1.1.1.1), 30 hops max\n 1  5.56.18.114  10.0 ms  10.1 ms  10.2 ms\n",
                          (14.6, 121.0), sources=geo.sources())
    assert route.to_dict()["hops"][0]["hop"] == 1


def test_ripestat_is_asked_only_for_what_the_city_file_does_not_know(monkeypatch):
    asyncio.run(_ripestat_is_asked_only_for_what_the_city_file_does_not_know(monkeypatch))


def test_without_a_city_file_every_address_goes_to_ripestat_as_before(monkeypatch):
    asyncio.run(_without_a_city_file_every_address_goes_to_ripestat_as_before(monkeypatch))


def test_a_city_file_that_fails_mid_lookup_falls_back_and_never_raises(monkeypatch):
    asyncio.run(_a_city_file_that_fails_mid_lookup_falls_back_and_never_raises(monkeypatch))
