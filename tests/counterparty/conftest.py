import os

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

import gzip
import json
import pathlib

import pytest

FIXTURES = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "counterparty"


def load_fixture(domain: str) -> dict:
    with gzip.open(FIXTURES / f"{domain}.json.gz", "rt", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(autouse=True)
def _no_limiter():
    from app.routers import counterparty
    counterparty.limiter.enabled = False
    yield


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """The daily caps live in the shared test database; without this, enough
    local runs exhaust them and the route tests see 429 instead of their case."""
    import sqlite3
    from app import config
    conn = sqlite3.connect(config.DB_PATH)
    for table in ('counterparty_rate_limit',):
        try:
            conn.execute(f"DELETE FROM {table}")
        except sqlite3.OperationalError:
            pass
    conn.commit()
    conn.close()
    yield
