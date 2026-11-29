"""Ground truth: live responses recorded once from the server, replayed offline.

The fixtures in tests/fixtures/counterparty were captured on the VPS with
tools/record_counterparty_fixtures.py. Each replays with FixtureSources at the
time it was recorded, so no test here touches the network.

The expectations come from earlier investigations. Where the live data no
longer matches them, the test asserts the RULE on the recorded evidence, never a
label tuned to the data (see the v3.40.0 report for each difference).
"""
import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.counterparty import verdict as V
from app.counterparty.engine import check
from app.counterparty.sources import FixtureSources

from .conftest import load_fixture


def replay(domain):
    fx = load_fixture(domain)
    now = datetime.strptime(fx["recorded_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    src = FixtureSources(fx["tape"])
    return asyncio.run(check(domain, src, now=now)), fx, now


def test_horsies_net_is_established_and_not_reregistered():
    r, fx, _ = replay("horsies.net")
    assert r["verdict"] == V.ESTABLISHED
    assert r["cards"]["registration"]["created"].startswith("1999-")
    # The RDAP change events are not transfers, so they are not an ownership break.
    assert not r["cards"]["registration"]["transfer_events"]
    assert any(e["action"] == "last changed" for e in r["cards"]["registration"]["events"])
    # GoDaddy-provisioned Microsoft 365: the NETORGFT marker and a tenant ID.
    mail = r["cards"]["mail"]
    assert mail["provider"] == "Microsoft 365"
    assert any(m["record"].upper().startswith("TXT NETORGFT") for m in mail["markers"])
    assert mail["tenant"]["tenant_id"] == "09457fb7-1a4e-4f6c-99d0-63d42fa4a812"
    assert r["cards"]["archive"]["first_capture"].startswith("1999-")


@pytest.mark.parametrize("domain,other", [("topnotchconstructionph.com", "topnotchconstruction.net"),
                                          ("topnotchconstruction.net", "topnotchconstructionph.com")])
def test_topnotch_pair_follows_the_two_identifier_rule(domain, other):
    """Expected IDENTITY CONFLICT naming the other domain IF the recorded data
    meets the 2-identifier rule. The verdict must agree with the rule either way."""
    r, _, _ = replay(domain)
    cols = r["cards"]["collision"]["collisions"]
    for c in cols:
        assert len(c["matched"]) >= V.COLLISION_MIN_MATCHES
    named = [c["domain"] for c in cols]
    if other in named:
        assert r["verdict"] == V.CONFLICT
        assert any(other in s["text"] for s in r["sentences"])
    else:
        assert r["verdict"] != V.CONFLICT or named


def test_get_turn_is_new():
    r, _, _ = replay("get-turn.com")
    assert r["verdict"] in (V.NEW, V.NEW_NO_PRESENCE)


def test_audiencevista_follows_the_rule_not_a_date():
    """Registered 2026-06-23 with a Microsoft 365 tenant. The label depends on the
    archive and the age, so the test derives it from the recorded evidence."""
    r, _, now = replay("audiencevista.com")
    reg = r["cards"]["registration"]
    created = V.parse_date(reg["created"])
    assert created.date().isoformat() == "2026-06-23"
    assert r["cards"]["mail"]["tenant"]["tenant_id"]
    first = V.parse_date((r["cards"]["archive"]["first_capture"] or "").replace("-", "") or None)
    if first and (created - first).days > V.REREG_MARGIN_DAYS:
        expected = V.REREGISTERED
    elif (now - created).days < V.NEW_NO_PRESENCE_DAYS and not first and not r["cards"]["website"]["status"]:
        expected = V.NEW_NO_PRESENCE
    elif (now - created).days < V.NEW_DAYS:
        expected = V.NEW
    else:
        expected = V.CONSISTENT
    assert r["verdict"] == expected


def test_osintph_info_control():
    r, _, _ = replay("osintph.info")
    assert r["verdict"] not in (V.NEW, V.REREGISTERED, V.CONFLICT)


@pytest.mark.parametrize("domain", ["horsies.net", "topnotchconstructionph.com", "topnotchconstruction.net",
                                    "get-turn.com", "audiencevista.com", "osintph.info"])
def test_replay_reproduces_the_recorded_live_verdict(domain):
    r, fx, _ = replay(domain)
    assert r["verdict"] == fx["live_verdict"]
    # The fixtures were recorded on 3.40.1; v3.40.2 added the snapshot fetches
    # as a source of their own, so compare the rest and require that one to
    # have answered (a valid fixture has no failed snapshot).
    others = [s for s in r["sources"] if s["key"] != "wayback_snapshots"]
    assert [sum(s["ok"] for s in others), len(others)] == fx["live_responded"]
    snap = [s for s in r["sources"] if s["key"] == "wayback_snapshots"]
    assert all(s["ok"] for s in snap)


# ---------- synthetic ----------

def test_all_sources_failing_is_inconclusive():
    src = FixtureSources({})
    r = asyncio.run(check("nothing-answers.example", src, now=datetime(2026, 11, 29, tzinfo=timezone.utc)))
    assert r["verdict"] == V.INCONCLUSIVE
    assert r["responded"] == 0


def _site(domain, body, ip="104.21.0.1"):
    rdap = {"ok": True, "parsed": {"events": {"registration": "2018-01-01T00:00:00Z"},
                                   "event_list": [{"action": "registration", "date": "2018-01-01T00:00:00Z"}],
                                   "registrar": {"name": "NameCheap, Inc."}, "status": []}}
    dns = {"ok": True, "nxdomain": False, "failed_types": [], "MX": [[10, "mx1.privateemail.com"]],
           "A": [ip], "AAAA": [], "TXT": [], "NS": ["ns1.cloudflare.com", "ns2.cloudflare.com"]}
    cdx = {"ok": True, "rows": [["timestamp", "statuscode"], ["201803010000", "200"]]}
    page = {"ok": True, "status": 200, "url": f"https://{domain}/", "url_final": f"https://{domain}/",
            "redirect_chain": [], "body": body}
    return {
        f"rdap|{domain}": rdap, f"dns|{domain}": dns, f"cdx_summary|{domain}": cdx,
        f"cdx_listing|{domain}": {"ok": True, "rows": [["timestamp", "original", "statuscode", "mimetype"]]},
        f"mail_auth|{domain}": {"ok": True, "spf": {}, "dmarc": {}, "dkim": []},
        f"fetch|https://{domain}/|{domain}": page,
        f"network|{ip}": {"ok": True, "asn": 13335, "asn_holder": "CLOUDFLARENET - Cloudflare, Inc."},
    }


def test_two_domains_sharing_only_cloudflare_and_a_registrar_are_not_a_collision():
    a = "alpha-trading.com"
    b = "alphatrading.net"
    tape = _site(a, "<title>Alpha Trading</title><p>Alpha Trading Corp.</p><p>Call 0917 111 2222</p>")
    other = _site(b, "<title>Alpha Trading Net</title><p>Beta Imports Inc.</p><p>Call 0918 333 4444</p>")
    tape.update({k: v for k, v in other.items() if k.startswith("fetch|")})
    tape[f"permutations|{a}|alpha-trading"] = [b]
    tape[f"resolve|{b}"] = {"resolves": True, "ips": ["104.21.0.1"], "cname": ""}
    r = asyncio.run(check(a, FixtureSources(tape), now=datetime(2026, 11, 29, tzinfo=timezone.utc)))
    assert r["cards"]["collision"]["fetched"] == 1
    assert r["cards"]["collision"]["collisions"] == []
    assert r["verdict"] != V.CONFLICT


def test_two_identifiers_in_common_is_a_collision():
    a = "alpha-trading.com"
    b = "alphatrading.net"
    tape = _site(a, "<p>Alpha Trading Corp.</p><p>Call 0917 111 2222</p><p>PCAB License No. 12345</p>")
    other = _site(b, "<p>Call us 09171112222</p><p>PCAB 12345</p>")
    tape.update({k: v for k, v in other.items() if k.startswith("fetch|")})
    tape[f"permutations|{a}|alpha-trading"] = [b]
    tape[f"resolve|{b}"] = {"resolves": True, "ips": ["104.21.0.1"], "cname": ""}
    r = asyncio.run(check(a, FixtureSources(tape), now=datetime(2026, 11, 29, tzinfo=timezone.utc)))
    assert r["verdict"] == V.CONFLICT
    assert r["cards"]["collision"]["collisions"][0]["domain"] == b


# ---------- v3.40.1 ----------

FIXTURES = ["horsies.net", "topnotchconstructionph.com", "topnotchconstruction.net",
            "get-turn.com", "audiencevista.com", "osintph.info"]


@pytest.mark.parametrize("domain", FIXTURES)
def test_fixture_was_recorded_with_its_sources_answering(domain):
    """A fixture recorded while a source was refused is not valid evidence. The
    archive, RDAP and DNS must all have answered in every recorded tape. (A site's
    own website not answering is a property of the site, not a refused source.)"""
    tape = load_fixture(domain)["tape"]
    failed = [k for k, v in tape.items()
              if k.split("|")[0] in ("cdx_summary", "cdx_listing", "snapshot", "rdap", "dns")
              and isinstance(v, dict) and not v.get("ok")]
    assert not failed, failed


def test_osintph_info_parked_first_snapshot_is_not_a_break():
    r, _, _ = replay("osintph.info")
    assert r["verdict"] not in (V.NEW, V.REREGISTERED, V.CONFLICT)
    snaps = r["cards"]["archive"]["snapshots"]
    assert any(s["parked"] for s in snaps), "the 2025-07 Hostinger parking capture is in the fixture"
    assert r["cards"]["archive"]["title_test"]["evidence"] != "break"


@pytest.mark.parametrize("domain", ["topnotchconstructionph.com", "topnotchconstruction.net", "audiencevista.com"])
def test_reregistered_fixtures_say_what_was_there_before_and_when(domain):
    r, _, _ = replay(domain)
    assert r["verdict"] == V.REREGISTERED
    texts = [s["text"] for s in r["sentences"]]
    assert any(t.startswith("The domain was registered again on ") and " ago." in t for t in texts)
    assert any(t.startswith("Before that date ") for t in texts)


def test_topnotch_net_archived_qode_footer_is_not_a_legal_name():
    """v3.40.0 read "Qode Interactive" (a theme vendor's footer in the 2023
    snapshot) as a legal name of topnotchconstruction.net."""
    r, _, _ = replay("topnotchconstruction.net")
    names = [i["value"] for i in r["cards"]["identity"]["items"] if i["type"] == "legal_name"]
    assert names and "Qode Interactive" not in names
