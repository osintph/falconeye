"""v3.40.2 item 1: COUNTERPARTY_LOGIC_VERSION moves with the logic.

The Counterparty result cache is keyed by the logic version, so an upgrade that
changes what a check returns never serves a result from the old logic. That only
works if the number is bumped. This test hashes every file under app/counterparty/
(the package docstring and the constant itself excepted) plus the shared parking
test it imports from Hunt, and compares the hash with the one recorded in
tests/counterparty/logic_version.json next to the version it was recorded for.

When it fails after a deliberate logic change:
  1. bump COUNTERPARTY_LOGIC_VERSION in app/counterparty/__init__.py
  2. run:  python -m tests.counterparty.test_logic_version --refresh
The refresh refuses to record a new hash under an unchanged version number.
"""
import ast
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PKG = ROOT / "app" / "counterparty"
RECORD = pathlib.Path(__file__).with_name("logic_version.json")


def logic_files():
    return sorted(p for p in PKG.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts and p.name != "__init__.py"
                  and p.suffix in (".py", ".txt", ".json"))


def logic_hash() -> str:
    h = hashlib.sha256()
    for p in logic_files():
        h.update(str(p.relative_to(ROOT)).encode() + b"\0" + p.read_bytes() + b"\0")
    h.update(b"app/hunt/candidate.py:detect_parked\0" + _function_source(
        ROOT / "app" / "hunt" / "candidate.py", "detect_parked").encode())
    return h.hexdigest()


def _function_source(path, name) -> str:
    """One function's source, read without importing the module (it needs a database)."""
    text = path.read_text()
    for node in ast.parse(text).body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(text, node)
    raise AssertionError(f"{name} not found in {path}")


def current_version() -> int:
    text = (PKG / "__init__.py").read_text()
    for node in ast.parse(text).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "COUNTERPARTY_LOGIC_VERSION":
            return node.value.value
    raise AssertionError("COUNTERPARTY_LOGIC_VERSION not found")


def test_logic_files_unchanged_or_version_bumped():
    rec = json.loads(RECORD.read_text())
    now = logic_hash()
    if now != rec["sha256"]:
        assert current_version() != rec["version"], (
            "Counterparty logic files changed but COUNTERPARTY_LOGIC_VERSION is still "
            f"{rec['version']}. If the change can alter what a check returns, bump it in "
            "app/counterparty/__init__.py; then (either way) run "
            "`python -m tests.counterparty.test_logic_version --refresh`.")
        raise AssertionError(
            f"COUNTERPARTY_LOGIC_VERSION is {current_version()}; record the new hash with "
            "`python -m tests.counterparty.test_logic_version --refresh`.")
    assert current_version() == rec["version"], (
        "COUNTERPARTY_LOGIC_VERSION changed without a logic change being recorded; run "
        "`python -m tests.counterparty.test_logic_version --refresh`.")


def test_logic_files_cover_the_verdict_modules():
    names = {p.name for p in logic_files()}
    assert {"engine.py", "verdict.py", "identity.py", "sources.py", "credit_vendors.txt"} <= names


def test_cache_key_carries_the_version():
    from app.routers import counterparty
    from app.utils import fehash
    assert counterparty.cache_key("example.com") != fehash.hmac_value("example.com")
    assert counterparty.cache_key("example.com") == fehash.hmac_value(f"v{current_version()}|example.com")


def test_old_version_row_is_not_served_and_is_swept(tmp_path, monkeypatch):
    import sqlite3
    from app.routers import counterparty
    from app.utils import cache, fehash
    old_key = fehash.hmac_value("v2|example.com")
    cache.set(counterparty._CACHE_TABLE, old_key, {"verdict": "OLD"}, key_col="domain_hash")
    assert cache.get(counterparty._CACHE_TABLE, counterparty.cache_key("example.com"), 24,
                     key_col="domain_hash") is None
    conn = sqlite3.connect(cache.DB_PATH)
    conn.execute(f"UPDATE {counterparty._CACHE_TABLE} SET fetched_at = datetime('now', '-25 hours') "
                 "WHERE domain_hash = ?", (old_key,))
    conn.commit()
    conn.close()
    assert counterparty.sweep_expired() >= 1
    conn = sqlite3.connect(cache.DB_PATH)
    left = conn.execute(f"SELECT COUNT(*) FROM {counterparty._CACHE_TABLE} WHERE domain_hash = ?",
                        (old_key,)).fetchone()[0]
    conn.close()
    assert left == 0


if __name__ == "__main__" and "--refresh" in sys.argv:
    sys.path.insert(0, str(ROOT))
    rec = json.loads(RECORD.read_text()) if RECORD.exists() else {"version": None, "sha256": ""}
    now = logic_hash()
    if now != rec["sha256"] and current_version() == rec["version"]:
        sys.exit(f"refusing: the logic changed but COUNTERPARTY_LOGIC_VERSION is still {rec['version']}. "
                 "Bump it first.")
    RECORD.write_text(json.dumps({"version": current_version(), "sha256": now}, indent=2) + "\n")
    print(f"recorded version {current_version()} sha256 {now}")
