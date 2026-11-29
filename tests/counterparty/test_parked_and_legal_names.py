"""v3.40.1 items 1 and 2: parked snapshots in the archive tests, and the legal-name rule.

Synthetic fixtures, replayed with FixtureSources: no network.
"""
import asyncio
from datetime import datetime, timezone

import pytest

from app.counterparty import identity as I
from app.counterparty import verdict as V
from app.counterparty.engine import check
from app.counterparty.sources import FixtureSources

NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)

HOSTINGER_PARKED = ("<html><head><title>Parked Domain name on Hostinger DNS system</title></head><body>"
                    "<h1>This domain is parked</h1><p>Hostinger DNS system. Get this domain.</p></body></html>")


def site_page(title, extra=""):
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1>{extra}</body></html>"


def tape_for(domain, created, captures, live_body, *, contact=None):
    """captures: list of (timestamp14, body). Builds every source answer."""
    months = sorted({ts[:6] for ts, _ in captures})
    t = {
        f"rdap|{domain}": {"ok": True, "parsed": {
            "events": {"registration": created}, "event_list": [{"action": "registration", "date": created}],
            "registrar": {"name": "Example Registrar"}, "status": []}},
        f"dns|{domain}": {"ok": True, "nxdomain": False, "failed_types": [], "MX": [[10, "mx.example.net"]],
                          "A": ["203.0.113.7"], "AAAA": [], "TXT": [], "NS": ["ns1.example.net"]},
        f"mail_auth|{domain}": {"ok": True, "spf": {}, "dmarc": {}, "dkim": []},
        f"cdx_summary|{domain}": {"ok": True, "rows": [["timestamp", "statuscode"]] + [[m + "01000000", "200"] for m in months]},
        f"cdx_listing|{domain}": {"ok": True, "rows": [["timestamp", "original", "statuscode", "mimetype"]]
                                  + [[ts, f"http://{domain}/", "200", "text/html"] for ts, _ in captures]},
        f"fetch|https://{domain}/|{domain}": {"ok": True, "status": 200, "url": f"https://{domain}/",
                                              "url_final": f"https://{domain}/", "redirect_chain": [],
                                              "body": live_body},
        "network|203.0.113.7": {"ok": True, "asn": 64500, "asn_holder": "EXAMPLE-AS"},
    }
    for ts, body in captures:
        t[f"snapshot|{ts}|http://{domain}/"] = {"ok": True, "status": 200, "url": "x", "url_final": "x",
                                                "redirect_chain": [], "body": body}
    if contact:
        t[f"fetch|https://{domain}/contact|{domain}"] = {"ok": True, "status": 200, "url": f"https://{domain}/contact",
                                                         "url_final": f"https://{domain}/contact",
                                                         "redirect_chain": [], "body": contact}
    return t


def run(domain, tape):
    src = FixtureSources(tape)
    return asyncio.run(check(domain, src, now=NOW)), src


# ---------- item 1: parked snapshots ----------

def test_parked_first_capture_then_real_site_is_not_reregistered():
    """The osintph.info case: registered before the first capture, the earliest
    snapshot is a Hostinger parking page, the latest is the real site, 13 months on."""
    caps = [("20250716000000", HOSTINGER_PARKED),
            ("20260822000000", site_page("OSINTPH: Digital Forensics & Cybersecurity Consulting")),
            ("20261021000000", site_page("OSINTPH: Digital Forensics & Cybersecurity Consulting"))]
    r, _ = run("osintph.example", tape_for("osintph.example", "2022-01-02T00:00:00Z", caps,
                                           site_page("OSINTPH: Digital Forensics & Cybersecurity Consulting")))
    assert r["verdict"] != V.REREGISTERED
    snaps = {s["date"]: s for s in r["cards"]["archive"]["snapshots"]}
    assert snaps["2025-07-16"]["parked"] is True
    tt = r["cards"]["archive"]["title_test"]
    assert tt["compared"] == ["2026-08-22", "2026-10-21"]
    assert tt["evidence"] != "break"


def test_only_one_non_parked_snapshot_gives_no_evidence():
    caps = [("20200101000000", HOSTINGER_PARKED), ("20230101000000", site_page("Acme Widgets"))]
    r, _ = run("acme-widgets.example", tape_for("acme-widgets.example", "2019-01-01T00:00:00Z", caps,
                                                site_page("Acme Widgets")))
    assert r["cards"]["archive"]["title_test"]["evidence"] == "none"
    assert r["verdict"] != V.REREGISTERED


def test_gap_counts_only_between_non_parked_captures():
    """A 30-month gap that ends at a parking capture is not a gap between site captures."""
    caps = [("20150101000000", site_page("Acme Widgets Trading")),
            ("20171001000000", HOSTINGER_PARKED),
            ("20180101000000", site_page("Online Casino Bonus Slots")),
            ("20180301000000", site_page("Online Casino Bonus Slots"))]
    r, _ = run("acme-widgets.example", tape_for("acme-widgets.example", "2010-01-01T00:00:00Z", caps,
                                                site_page("Online Casino Bonus Slots")))
    tt = r["cards"]["archive"]["title_test"]
    assert tt["compared"][0] == "2015-01-01"


def test_different_business_before_registration_is_reregistered_with_that_sentence():
    caps = [("20150301000000", site_page("Bayside Seafood Restaurant | Manila")),
            ("20190601000000", site_page("Bayside Seafood Restaurant | Manila")),
            ("20250101000000", site_page("Crypto Yield Platform"))]
    r, _ = run("bayside.example", tape_for("bayside.example", "2024-06-23T00:00:00Z", caps,
                                           site_page("Crypto Yield Platform")))
    assert r["verdict"] == V.REREGISTERED
    texts = " ".join(s["text"] for s in r["sentences"])
    assert "registered again on 2024-06-23, 2 years ago" in texts
    assert "Before that date a different site was published at this name (title: Bayside Seafood Restaurant | Manila)." in texts


def test_parking_only_before_registration_says_so():
    caps = [("20210101000000", HOSTINGER_PARKED), ("20260801000000", site_page("Audience Vista"))]
    r, _ = run("vista.example", tape_for("vista.example", "2026-06-23T00:00:00Z", caps, site_page("Audience Vista")))
    assert r["verdict"] == V.REREGISTERED
    texts = " ".join(s["text"] for s in r["sentences"])
    assert "Before that date the name showed only parking or for-sale pages." in texts
    assert "5 months ago" in texts


def test_at_most_one_extra_snapshot_is_fetched_for_the_date_rule():
    """Earliest capture parked, a real pre-registration capture not among the three
    chosen: exactly one extra snapshot is fetched, and it decides the sentence."""
    caps = [("20140101000000", HOSTINGER_PARKED),
            ("20180601000000", site_page("Old Bakery Cebu")),
            ("20190101000000", site_page("Old Bakery Cebu")),
            ("20250601000000", site_page("Loan App"))]
    tape = tape_for("bakery.example", "2024-01-01T00:00:00Z", caps, site_page("Loan App"))
    r, src = run("bakery.example", tape)
    roles = [s["role"] for s in r["cards"]["archive"]["snapshots"]]
    assert roles.count("before registration") <= 1 and len(roles) <= 4
    texts = " ".join(s["text"] for s in r["sentences"])
    assert "different site" in texts and "Old Bakery Cebu" in texts


def test_every_reregistered_sentence_set_says_how_long_ago():
    for kw in ({"created": "2026-06-23T00:00:00Z", "first_capture": "20250425000000"},):
        d = V.decide({"domain": "x.example", "groups": dict.fromkeys(V.SIGNAL_GROUPS, True), "rdap_ok": True,
                      "dns_ok": True, "events": [], "capture_months": 2, "longest_gap": {"months": 1},
                      "title_test": {"evidence": "none"}, "live_site": True, "prereg": {"kind": "parked"}, **kw},
                     NOW)
        assert d["verdict"] == V.REREGISTERED
        assert "5 months ago" in d["sentences"][0]["text"]


@pytest.mark.parametrize("days,text", [(1, "1 day ago"), (45, "45 days ago"), (159, "5 months ago"),
                                       (700, "22 months ago"), (1283, "3 years ago")])
def test_ago_wording(days, text):
    assert V._ago(days) == text


# ---------- item 2: legal names ----------

QODE_FOOTER = ("<html><head><title>House Builders Philippines | Top-Notch Construction Company</title></head><body>"
               "<p>Call 0962 685 1503</p><footer><p>&copy; 2023 Qode Interactive, All Rights Reserved</p>"
               "<p>Powered by WordPress</p></footer></body></html>")


def legal_names(html, domain, contact=()):
    return [i["value"] for i in I.corroborate(I.extract(html, f"https://{domain}/", domain), list(contact))
            if i["type"] == "legal_name"]


def test_qode_interactive_footer_is_not_a_legal_name():
    assert "Qode Interactive" not in legal_names(QODE_FOOTER, "topnotchconstruction.net")
    assert legal_names(QODE_FOOTER, "topnotchconstruction.net") == []


def test_vendor_in_json_ld_is_not_a_legal_name_either():
    html = ('<script type="application/ld+json">{"@type":"Organization","name":"Qode Interactive"}</script>'
            + QODE_FOOTER)
    assert legal_names(html, "topnotchconstruction.net") == []


@pytest.mark.parametrize("credit", ["Powered by", "Theme by", "Designed by", "Developed by", "Built with",
                                    "Website by", "Ginawa ni", "Dinisenyo ni", "Pinapagana ng"])
def test_credit_lines_never_give_a_legal_name(credit):
    html = f"<footer><p>{credit} &copy; 2024 Pixel Forge Studio</p><p>{credit} Pixel Forge Studio Inc.</p></footer>"
    assert legal_names(html, "pixelforge.example") == []


def test_copyright_name_sharing_the_brand_label_is_kept():
    html = "<footer><p>&copy; 2024 Top-Notch Construction. All rights reserved.</p></footer>"
    assert legal_names(html, "topnotchconstructionph.com") == ["Top-Notch Construction"]


def test_copyright_name_without_a_brand_word_needs_the_contact_page():
    home = "<footer><p>&copy; 2024 Bayside Logistics Corp. All rights reserved.</p></footer>"
    assert legal_names(home, "bslcargo.example") == []
    contact = ("<h1>Contact us</h1><p>Bayside Logistics Corp. is registered in Pasig City.</p>"
               "<footer><p>&copy; 2024 Bayside Logistics Corp.</p></footer>")
    assert legal_names(home, "bslcargo.example", [contact]) == ["Bayside Logistics Corp"]


def test_a_footer_repeated_on_the_contact_page_is_not_corroboration():
    home = "<footer><p>&copy; 2024 Bayside Logistics Corp.</p></footer>"
    contact = "<h1>Contact</h1><p>Call us.</p><footer><p>&copy; 2024 Bayside Logistics Corp.</p></footer>"
    assert legal_names(home, "bslcargo.example", [contact]) == []


def test_the_page_text_legal_form_path_is_gone():
    """Before v3.40.1 any "X Company" in page text became a legal name."""
    html = "<p>Designers Top-Notch is an Architectural Firm and Construction Company</p><p>Acme Holdings Inc.</p>"
    assert legal_names(html, "acme.example") == []


def test_deny_list_holds_the_required_vendors():
    for name in ("Qode Interactive", "ThemeForest", "Elementor", "WordPress", "Wix", "Squarespace",
                 "Hostinger", "GoDaddy"):
        assert I.is_vendor_name(name), name
        assert I.is_vendor_name(f"{name} Ltd."), name
    assert not I.is_vendor_name("Top-Notch Construction")


def test_qode_site_end_to_end_has_no_qode_legal_name():
    caps = [("20230601000000", QODE_FOOTER)]
    r, _ = run("topnotchconstruction.example",
               tape_for("topnotchconstruction.example", "2023-05-25T00:00:00Z", caps, QODE_FOOTER))
    names = [i["value"] for i in r["cards"]["identity"]["items"] if i["type"] == "legal_name"]
    assert "Qode Interactive" not in names
