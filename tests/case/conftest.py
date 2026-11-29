import os

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

import json
import pathlib

import pytest

FIX = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "case"


@pytest.fixture
def freetsa():
    """A real FreeTSA reply, requested once on 2026-11-29 for a fixed digest."""
    meta = json.loads((FIX / "freetsa_reply.json").read_text())
    return {"der": (FIX / "freetsa_reply.tsr").read_bytes(), "req": (FIX / "freetsa_request.tsq").read_bytes(),
            "digest": bytes.fromhex(meta["digest_hex"]), "nonce": int(meta["nonce"])}


@pytest.fixture(autouse=True)
def _no_limiter():
    from app.routers import case
    case.limiter.enabled = False
    yield


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """The daily caps live in the shared test database; without this, enough
    local runs exhaust them and the route tests see 429 instead of their case."""
    import sqlite3
    from app import config
    conn = sqlite3.connect(config.DB_PATH)
    for table in ('case_timestamp_rate_limit', 'case_summary_rate_limit'):
        try:
            conn.execute(f"DELETE FROM {table}")
        except sqlite3.OperationalError:
            pass
    conn.commit()
    conn.close()
    yield
