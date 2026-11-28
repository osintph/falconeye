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
