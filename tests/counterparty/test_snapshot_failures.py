"""v3.40.2 item 2: a failed Wayback snapshot fetch shows, and is never read as "no evidence".

Synthetic fixtures, replayed with FixtureSources: no network. A failed fetch is
recorded the way RecordingSources records one: {"ok": False, "error": ...}.
"""
from app.counterparty import verdict as V

from .test_parked_and_legal_names import HOSTINGER_PARKED, run, site_page, tape_for

FAILED = {"ok": False, "error": "timeout"}


def _fail(tape, domain, ts):
    tape[f"snapshot|{ts}|http://{domain}/"] = dict(FAILED)
    return tape


def _snap_source(r):
    return next(s for s in r["sources"] if s["key"] == "wayback_snapshots")


def test_latest_snapshot_failed_means_title_test_not_run():
    """The 3.40.1 live osintph.info run: parked earliest, readable after-gap, latest failed."""
    d = "osintph.example"
    caps = [("20250716000000", HOSTINGER_PARKED),
            ("20260822000000", site_page("OSINTPH: Digital Forensics")),
            ("20261021000000", site_page("OSINTPH: Digital Forensics"))]
    tape = _fail(tape_for(d, "2022-01-02T00:00:00Z", caps, site_page("OSINTPH: Digital Forensics")),
                 d, "20261021000000")
    r, _ = run(d, tape)
    tt = r["cards"]["archive"]["title_test"]
    assert tt["evidence"] == "not_run"
    assert tt["reason"] == "snapshot fetch failed"
    assert tt["failed"] == ["latest 2026-10-21"]
    snap = {s["date"]: s for s in r["cards"]["archive"]["snapshots"]}["2026-10-21"]
    assert snap["fetch_failed"] is True and snap["ok"] is False
    src = _snap_source(r)
    assert src["ok"] is False and "latest 2026-10-21" in src["failed_note"]
    assert r["responded"] == r["queried"] - 1
    assert r["verdict"] != V.REREGISTERED


def test_failure_inside_the_compared_window_still_counts_but_test_runs():
    d = "acme.example"
    caps = [("20150101000000", site_page("Acme Widgets")),
            ("20180101000000", site_page("Acme Widgets")),
            ("20200101000000", site_page("Acme Widgets"))]
    tape = tape_for(d, "2010-01-01T00:00:00Z", caps, site_page("Acme Widgets"))
    picked = [s["timestamp"] for s in run(d, tape)[0]["cards"]["archive"]["snapshots"]]
    middle = sorted(picked)[1]
    r, _ = run(d, _fail(tape, d, middle))
    assert r["cards"]["archive"]["title_test"]["evidence"] == "match"
    assert _snap_source(r)["ok"] is False


def test_all_snapshots_answering_counts_as_responded():
    d = "fine.example"
    caps = [("20150101000000", site_page("Fine Goods")), ("20200101000000", site_page("Fine Goods"))]
    r, _ = run(d, tape_for(d, "2010-01-01T00:00:00Z", caps, site_page("Fine Goods")))
    assert _snap_source(r)["ok"] is True
    assert "failed_note" not in _snap_source(r)
    assert r["cards"]["archive"]["title_test"]["evidence"] == "match"


def test_pre_registration_snapshot_failed_says_so_instead_of_guessing():
    d = "bayside.example"
    caps = [("20150301000000", site_page("Bayside Seafood Restaurant")),
            ("20250101000000", site_page("Crypto Yield Platform"))]
    tape = _fail(tape_for(d, "2024-06-23T00:00:00Z", caps, site_page("Crypto Yield Platform")),
                 d, "20150301000000")
    r, _ = run(d, tape)
    assert r["verdict"] == V.REREGISTERED
    assert r["cards"]["archive"]["pre_registration"]["kind"] == "fetch_failed"
    texts = " ".join(s["text"] for s in r["sentences"])
    assert "could not be fetched, so this check does not say what it was" in texts
    assert "only parking" not in texts and "different site" not in texts
    assert r["cards"]["archive"]["title_test"]["evidence"] == "not_run"


def test_parked_before_registration_plus_a_failed_fetch_is_not_called_parking_only():
    """One parking capture read and one failed: the failed one may have been a real site."""
    d = "vista.example"
    caps = [("20200101000000", HOSTINGER_PARKED), ("20210101000000", site_page("Old Vista Shop")),
            ("20260801000000", site_page("Audience Vista"))]
    tape = _fail(tape_for(d, "2026-06-23T00:00:00Z", caps, site_page("Audience Vista")), d, "20210101000000")
    r, _ = run(d, tape)
    assert any(s["timestamp"] == "20210101000000" and s["fetch_failed"]
               for s in r["cards"]["archive"]["snapshots"])
    assert r["cards"]["archive"]["pre_registration"]["kind"] == "fetch_failed"
    texts = " ".join(s["text"] for s in r["sentences"])
    assert "only parking or for-sale pages" not in texts
