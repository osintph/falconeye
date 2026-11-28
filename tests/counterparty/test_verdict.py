"""The deterministic Counterparty Check verdict. Pure: no network, no fixtures."""
import re
from datetime import datetime, timezone

import pytest

from app.counterparty import verdict as V

NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)


def sig(**kw):
    base = {"domain": "example.com",
            "groups": {"registration": True, "archive": True, "mail": True, "website": True},
            "rdap_ok": True, "dns_ok": True, "created": "2010-01-01T00:00:00Z", "events": [],
            "first_capture": "20100301000000", "capture_months": 120,
            "longest_gap": {"months": 2, "from": "2012-01", "to": "2012-03"},
            "title_test": {"evidence": "none"}, "live_site": True, "parked": False,
            "collisions": [], "collision_checked": True, "mail_provider": "other", "tenant_id": None}
    base.update(kw)
    return base


# ---------- precedence and each rule ----------

def test_established():
    assert V.decide(sig(), NOW)["verdict"] == V.ESTABLISHED


def test_inconclusive_when_rdap_fails():
    assert V.decide(sig(rdap_ok=False, groups={"registration": False, "archive": True, "mail": True,
                                                "website": True}), NOW)["verdict"] == V.INCONCLUSIVE


def test_inconclusive_when_dns_fails():
    assert V.decide(sig(dns_ok=False), NOW)["verdict"] == V.INCONCLUSIVE


def test_inconclusive_when_fewer_than_three_groups_answer():
    g = {"registration": True, "archive": False, "mail": True, "website": False}
    assert V.decide(sig(groups=g), NOW)["verdict"] == V.INCONCLUSIVE


def test_three_groups_are_enough():
    g = {"registration": True, "archive": False, "mail": True, "website": True}
    assert V.decide(sig(groups=g), NOW)["verdict"] != V.INCONCLUSIVE


def test_conflict_overrides_rereg_and_new():
    col = [{"domain": "other.com", "matched": [{}, {}], "matched_labels": ["phone number", "licence number"]}]
    d = V.decide(sig(created="2026-11-01T00:00:00Z", collisions=col), NOW)
    assert d["verdict"] == V.CONFLICT
    assert any("other.com" in s["text"] for s in d["sentences"])


def test_inconclusive_beats_conflict():
    col = [{"domain": "other.com", "matched": [{}, {}], "matched_labels": ["a", "b"]}]
    assert V.decide(sig(dns_ok=False, collisions=col), NOW)["verdict"] == V.INCONCLUSIVE


def test_drop_caught_domain_creation_after_first_capture():
    """Synthetic drop-catch: archived from 2015, registered again in 2025."""
    d = V.decide(sig(created="2025-02-01T00:00:00Z", first_capture="20150101000000"), NOW)
    assert d["verdict"] == V.REREGISTERED
    assert any("registered again on 2025-02-01" in s["text"] for s in d["sentences"])


def test_creation_within_margin_of_first_capture_is_not_a_break():
    d = V.decide(sig(created="2015-01-20T00:00:00Z", first_capture="20150101000000"), NOW)
    assert d["verdict"] != V.REREGISTERED


def test_last_changed_without_transfer_is_not_a_break():
    ev = [{"action": "registration", "date": "1999-08-24T04:27:45Z"},
          {"action": "last changed", "date": "2022-09-13T00:00:00Z"}]
    d = V.decide(sig(created="1999-08-24T04:27:45Z", first_capture="19991127211103", events=ev), NOW)
    assert d["verdict"] == V.ESTABLISHED
    assert any("not a transfer" in s["text"] for s in d["sentences"])


def test_new_no_presence():
    d = V.decide(sig(created="2026-08-01T00:00:00Z", first_capture=None, capture_months=0,
                     live_site=False), NOW)
    assert d["verdict"] == V.NEW_NO_PRESENCE


def test_no_presence_needs_the_archive_to_have_answered():
    g = {"registration": True, "archive": False, "mail": True, "website": True}
    d = V.decide(sig(created="2026-08-01T00:00:00Z", first_capture=None, capture_months=0,
                     live_site=False, groups=g), NOW)
    assert d["verdict"] != V.NEW_NO_PRESENCE
    assert any("could not be checked" in s["text"] for s in d["sentences"])


def test_new():
    d = V.decide(sig(created="2026-10-01T00:00:00Z", first_capture="20261005000000", capture_months=1), NOW)
    assert d["verdict"] == V.NEW


def test_consistent_when_young_but_not_new():
    d = V.decide(sig(created="2025-06-01T00:00:00Z", first_capture="20250701000000", capture_months=12), NOW)
    assert d["verdict"] == V.CONSISTENT


# ---------- correction B: the title test ----------

def test_titles_made_only_of_the_domain_name_give_no_evidence():
    """horsies.net: 'Horsies.net' alone has no tokens left once the domain's own
    words are removed, so the test says nothing either way."""
    t = V.title_test({"title": "Horsies.net: Horse Classifieds"}, {"title": "Horsies.net"}, 20, "horsies.net")
    assert t["evidence"] == "none"
    assert "horsies" not in t["earliest_tokens"] and "net" not in t["earliest_tokens"]


def test_domain_labels_tld_and_stop_words_are_excluded():
    toks = V.title_tokens(["Welcome to Horsies.net | The Home of horsies NET"], "horsies.net")
    assert toks == set()


def test_shared_words_beyond_the_domain_are_a_match():
    t = V.title_test({"title": "Horsies.net Model Horses"}, {"title": "Model horses at Horsies.net"}, 20,
                     "horsies.net")
    assert t["evidence"] == "match" and "horses" in t["shared"] and "model" in t["shared"]


def test_drop_caught_domain_that_keeps_its_name_in_the_title_is_reregistered():
    """The fixture correction B asks for: the new owner keeps the domain name in the
    title but everything else changes, across a long capture gap."""
    early = {"title": "Acme Widgets | acme-widgets.com", "og_site_name": "Acme Widgets"}
    late = {"title": "acme-widgets.com - Online Casino Bonus Slots", "og_site_name": "acme-widgets.com"}
    t = V.title_test(early, late, 26, "acme-widgets.com")
    assert t["evidence"] == "break"
    d = V.decide(sig(domain="acme-widgets.com", created="2012-01-01T00:00:00Z",
                     first_capture="20120301000000", title_test=t,
                     longest_gap={"months": 26, "from": "2019-01", "to": "2021-03"}), NOW)
    assert d["verdict"] == V.REREGISTERED


def test_no_shared_words_without_a_long_gap_is_not_evidence():
    t = V.title_test({"title": "Acme Widgets"}, {"title": "Casino Bonus"}, 5, "acme.com")
    assert t["evidence"] == "none"


# ---------- wording ----------

FORBIDDEN = re.compile(r"\b(legitimate|safe|scam|fraud|fraudulent|trustworthy)\b", re.I)


@pytest.mark.parametrize("kw", [
    {}, {"created": "2025-02-01T00:00:00Z", "first_capture": "20150101000000"},
    {"created": "2026-11-01T00:00:00Z"}, {"dns_ok": False}, {"parked": True},
    {"collisions": [{"domain": "x.com", "matched": [{}, {}], "matched_labels": ["a", "b"]}]},
])
def test_verdict_sentences_never_use_judgement_words(kw):
    for s in V.decide(sig(**kw), NOW)["sentences"]:
        assert not FORBIDDEN.search(s["text"]), s["text"]
        assert s["card"] in ("registration", "archive", "mail", "website", "identity", "collision", "sources")


def test_thresholds_are_named_constants_in_one_file():
    for name in ("MIN_SIGNAL_GROUPS", "COLLISION_MIN_MATCHES", "REREG_MARGIN_DAYS", "REREG_GAP_MONTHS",
                 "NEW_NO_PRESENCE_DAYS", "NEW_DAYS", "ESTABLISHED_DOMAIN_YEARS", "ESTABLISHED_ARCHIVE_YEARS"):
        assert isinstance(getattr(V, name), int)
