"""Suite-wide isolation.

The Route Map places hops from the DB-IP Lite files in ROUTEMAP_DBIP_DIR when
they exist (v3.42.0). On a box where they do (the server, a VM after
provisioning) every Route Map test would otherwise run against whatever month
is installed there, and pass or fail by machine. Each test starts with an empty
directory and no open reader; the DB-IP tests put their own files in.

app is imported inside the fixture, not here: several test modules set
FALCONEYE_DB before their first app import, and app.config reads it once.
"""
import pytest


@pytest.fixture(autouse=True)
def _no_installed_dbip(tmp_path_factory, monkeypatch):
    from app.routemap import dbip
    empty = tmp_path_factory.mktemp("dbip-empty")
    monkeypatch.setattr(dbip, "ROUTEMAP_DBIP_DIR", str(empty))
    dbip._reset_for_tests()
    yield
    dbip._reset_for_tests()
