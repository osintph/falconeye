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
