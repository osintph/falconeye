"""v3.40.3 item 2: the IP Reputation and Domain Intel logic versions move with
the logic, as COUNTERPARTY_LOGIC_VERSION does for the Counterparty Check.

Each cache key starts with its logic version (app/logic_versions.py), so an
upgrade that changes what a lookup returns never serves a row from the old code.
That only holds if the number is bumped. This test hashes the files that shape
each cached result and compares the hash with the one recorded in
tests/unit/cache_logic_versions.json next to the version it was recorded for.

When it fails after a change that can alter a cached result:
  1. bump the number in app/logic_versions.py
  2. run:  python -m tests.unit.test_cache_logic_versions --refresh
The refresh refuses to record a new hash under an unchanged version number.
"""
import ast
import hashlib
import json
import os
import pathlib
import sqlite3
import sys

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD = pathlib.Path(__file__).with_name("cache_logic_versions.json")
VERSIONS = ROOT / "app" / "logic_versions.py"

# The files that shape each cached result. app/logic_versions.py is left out on
# purpose, so a bump does not itself change a hash.
LOGIC_FILES = {
    "ip_intel": {
        "constant": "IP_INTEL_LOGIC_VERSION",
        "files": ["app/routers/ip_intel.py", "app/utils/abusech.py", "app/ip_sources/*.py"],
    },
    "domain_intel": {
        "constant": "DOMAIN_INTEL_LOGIC_VERSION",
        "files": ["app/routers/domain_intel.py", "app/utils/domain.py"],
    },
}


def logic_files(name):
    out = []
    for pattern in LOGIC_FILES[name]["files"]:
        out.extend(p for p in ROOT.glob(pattern) if p.is_file())
    return sorted(set(out))


def logic_hash(name) -> str:
    h = hashlib.sha256()
    for p in logic_files(name):
        h.update(str(p.relative_to(ROOT)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def current_version(name) -> int:
    const = LOGIC_FILES[name]["constant"]
    for node in ast.parse(VERSIONS.read_text()).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == const:
            return node.value.value
    raise AssertionError(f"{const} not found in app/logic_versions.py")


def _record():
    return json.loads(RECORD.read_text())


import pytest  # noqa: E402


@pytest.mark.parametrize("name", sorted(LOGIC_FILES))
def test_logic_files_unchanged_or_version_bumped(name):
    rec = _record()[name]
    const = LOGIC_FILES[name]["constant"]
    if logic_hash(name) != rec["sha256"]:
        assert current_version(name) != rec["version"], (
            f"{name} logic files changed but {const} is still {rec['version']}. If the "
            "change can alter a cached result, bump it in app/logic_versions.py; then "
            "(either way) run `python -m tests.unit.test_cache_logic_versions --refresh`.")
        raise AssertionError(
            f"{const} is {current_version(name)}; record the new hash with "
            "`python -m tests.unit.test_cache_logic_versions --refresh`.")
    assert current_version(name) == rec["version"], (
        f"{const} changed without a logic change being recorded; run "
        "`python -m tests.unit.test_cache_logic_versions --refresh`.")


@pytest.mark.parametrize("name", sorted(LOGIC_FILES))
def test_the_hashed_set_is_not_empty(name):
    assert logic_files(name), name


def test_ip_sources_are_covered():
    names = {p.name for p in logic_files("ip_intel")}
    assert {"ip_intel.py", "reputation.py", "asn_intel.py", "infrastructure.py"} <= names


def test_cache_keys_carry_the_version():
    from app import logic_versions
    from app.routers import domain_intel, ip_intel
    assert ip_intel.cache_key("192.0.2.1") == f"v{logic_versions.IP_INTEL_LOGIC_VERSION}|192.0.2.1"
    assert domain_intel.cache_key("example.com") == \
        f"v{logic_versions.DOMAIN_INTEL_LOGIC_VERSION}|example.com"


def _db():
    from app.config import DB_PATH
    return sqlite3.connect(DB_PATH)


def test_an_old_ip_row_is_never_served_and_is_swept():
    from app.routers import ip_intel
    from app.utils import cache
    ip = "192.0.2.77"
    # A 3.40.2 row (no prefix) and a row from another version, both fresh.
    cache.set(ip_intel.CACHE_TABLE, ip, {"ip": ip, "verdict": "OLD"}, key_col="ip")
    cache.set(ip_intel.CACHE_TABLE, f"v999|{ip}", {"ip": ip, "verdict": "OTHER"}, key_col="ip")
    conn = _db()
    conn.row_factory = sqlite3.Row
    assert ip_intel.get_cached(conn, ip) is None
    conn.close()
    assert ip_intel.sweep_cache() >= 2
    conn = _db()
    left = conn.execute("SELECT COUNT(*) FROM ip_intel_cache WHERE ip IN (?, ?)",
                        (ip, f"v999|{ip}")).fetchone()[0]
    conn.close()
    assert left == 0


def test_a_current_ip_row_is_served_until_its_ttl():
    from app.routers import ip_intel
    ip = "192.0.2.78"
    conn = _db()
    conn.row_factory = sqlite3.Row
    ip_intel.store_cache(conn, ip, {"ip": ip, "verdict": "NOW"})
    assert ip_intel.get_cached(conn, ip)["verdict"] == "NOW"
    ip_intel.sweep_cache()
    assert ip_intel.get_cached(conn, ip)["verdict"] == "NOW", "a fresh current row survives"
    conn.execute("UPDATE ip_intel_cache SET fetched_at = datetime('now', '-7 hours') WHERE ip = ?",
                 (ip_intel.cache_key(ip),))
    conn.commit()
    assert ip_intel.sweep_cache() >= 1
    assert ip_intel.get_cached(conn, ip) is None
    conn.close()


def test_an_old_domain_row_is_never_served_and_is_swept():
    from app.routers import domain_intel
    d = "old-row-parity.test"
    conn = _db()
    conn.row_factory = sqlite3.Row
    for key in (d, f"v999|{d}"):
        conn.execute("INSERT OR REPLACE INTO domain_intel_cache (domain, whois_text, fetched_at) "
                     "VALUES (?, 'OLD', CURRENT_TIMESTAMP)", (key,))
    conn.commit()
    assert domain_intel.get_cached(conn, d) is None
    conn.close()
    assert domain_intel.sweep_cache() >= 2
    conn = _db()
    left = conn.execute("SELECT COUNT(*) FROM domain_intel_cache WHERE domain IN (?, ?)",
                        (d, f"v999|{d}")).fetchone()[0]
    conn.close()
    assert left == 0


def test_a_current_domain_row_round_trips_and_its_partial_retry_hits_the_same_row():
    from app.routers import domain_intel
    d = "current-row-parity.test"
    conn = _db()
    conn.row_factory = sqlite3.Row
    domain_intel.store_cache(conn, d, None, "WHOIS v1", {"A": []}, None, None)
    assert domain_intel.get_cached(conn, d)["whois_text"] == "WHOIS v1"
    domain_intel.update_cached(conn, d, None, "WHOIS v2", {"A": []}, None, None)
    assert domain_intel.get_cached(conn, d)["whois_text"] == "WHOIS v2"
    n = conn.execute("SELECT COUNT(*) FROM domain_intel_cache WHERE domain LIKE ?",
                     (f"%{d}",)).fetchone()[0]
    conn.close()
    assert n == 1


def test_the_sweep_runs_both_parts():
    text = (ROOT / "app" / "sweep.py").read_text()
    assert 'part("ip_intel_cache"' in text and 'part("domain_intel_cache"' in text


if __name__ == "__main__" and "--refresh" in sys.argv:
    sys.path.insert(0, str(ROOT))
    rec = _record() if RECORD.exists() else {}
    out = {}
    for name in sorted(LOGIC_FILES):
        old = rec.get(name, {"version": None, "sha256": ""})
        now = logic_hash(name)
        if now != old["sha256"] and current_version(name) == old["version"]:
            sys.exit(f"refusing: {name} logic changed but {LOGIC_FILES[name]['constant']} is "
                     f"still {old['version']}. Bump it first.")
        out[name] = {"version": current_version(name), "sha256": now}
    RECORD.write_text(json.dumps(out, indent=2) + "\n")
    print("recorded", json.dumps(out))
