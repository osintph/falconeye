"""v3.42.3: no table in a server-side PDF (Attack Surface, Phishing Hunt) breaks
a value inside itself.

The live Attack Surface report of 11 Dec 2026 split "cloudflare" into
"cloudflar" / "e" on every host row and an IPv6 address after its third group.
Each report is rendered from a worst-case fixture (50 hosts, several full-length
IPv6 addresses per host, "cloudflare" and longer server names; a hunt with long
domains, registrars and evidence). Every Table built while rendering is
recorded, and after the build every cell's lines, as ReportLab actually broke
them, are read back: each protected token of the cell (anything that is not a
URL or a dotted hostname, which may wrap) must sit whole on one line.
Documentation addresses and example domains only.
"""
import ipaddress
import os
import re

import pytest

os.environ.setdefault("FALCONEYE_DB", "/tmp/falconeye_test.db")

from app.pdf import report as R  # noqa: E402

TAG = re.compile(r"<[^>]+>")


def _breakable(tok: str) -> bool:
    """Independent of the implementation: may this token wrap anywhere?"""
    t = tok.strip("()[]{},;:'\"")
    if not t:
        return True
    try:
        ipaddress.ip_network(t, strict=False)
        return False
    except ValueError:
        pass
    if "://" in t or "/" in t:
        return True
    return "." in t and any(c.isalpha() for c in t) and len(t) > 12


def _line_texts(para):
    bl = getattr(para, "blPara", None)
    if bl is None:
        return None
    out = []
    for ln in bl.lines:
        if isinstance(ln, tuple):
            out.append(" ".join(ln[1]))
        else:
            words = getattr(ln, "words", ln)
            out.append("".join(getattr(f, "text", "") for f in words))
    return out


def _plain(para):
    text = para.text if hasattr(para, "text") else str(para)
    text = text.replace("<br/>", "\n")
    return TAG.sub("", text).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")


def _render(payload, tmp_path, monkeypatch):
    tables = []
    real = R.Table

    class Recording(real):
        def __init__(self, data, *a, **k):
            super().__init__(data, *a, **k)
            tables.append(data)

    monkeypatch.setattr(R, "Table", Recording)
    out = tmp_path / "r.pdf"
    R.render_report(payload, str(out))
    pages = out.read_bytes().count(b"/Type /Page\n") or len(re.findall(rb"/Type\s*/Page[^s]", out.read_bytes()))
    return tables, pages


def _split_values(tables):
    bad = []
    for data in tables:
        for row in data:
            for cell in row:
                lines = _line_texts(cell) if hasattr(cell, "blPara") else None
                if not lines:
                    continue
                for src_line in _plain(cell).split("\n"):
                    for tok in src_line.split():
                        if _breakable(tok):
                            continue
                        core = tok.strip("()[]{},;'\"")
                        if not core:
                            continue
                        _split_values.checked += 1
                        if not any(core in ln for ln in lines):
                            bad.append((core, lines))
    return bad


_split_values.checked = 0


V6 = ["2001:0db8:0000:0000:0000:ff00:0042:{:04x}", "2001:0db8:85a3:0000:0000:8a2e:0370:{:04x}",
      "2001:db8:3037::6815:{:x}"]


def _asm_payload(n_hosts=50):
    hosts = []
    for i in range(n_hosts):
        kind = ("own", "cdn", "reference")[i % 3]
        hosts.append({
            "host": f"svc{i}.region-{i % 7}.long-subdomain-name.example.com",
            "kind": kind,
            "resolved_ips": [V6[0].format(i), V6[1].format(i), V6[2].format(i), f"192.0.2.{i}",
                             f"198.51.100.{200 + i % 50}"],
            "cname": "edge.cdn-provider.example.net" if kind == "reference" else "",
            "cdn": "cloudflare" if kind == "cdn" else "",
            "ports": [22, 80, 443, 8443, 10443] if kind == "own" else [],
            "server": ("cloudflare", "Microsoft-Azure-Application-Gateway/v2", "nginx",
                       "AmazonS3", "Apache/2.4.58 (Ubuntu)")[i % 5],
            "tls": {"issuer": "Let's Encrypt"} if i % 2 else {"issuer": "Google Trust Services"},
        })
    findings = [{"severity": sev, "title": "Open service exposed to the internet",
                 "host": "svc1.region-1.long-subdomain-name.example.com",
                 "detail": "Port 8443 answered with cloudflare on 2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
                           "and 192.0.2.10; see https://www.example.com/a/very/long/path/that/may/wrap/anywhere",
                 "remediation": "Close the service or restrict it to known addresses."}
                for sev in ("critical", "high", "medium", "low", "info")]
    return {
        "kind": "asm", "title": "example.com", "generated_ts": 1765400000, "mode": "operator",
        "engagement": "ENG-2026-001", "incomplete": False,
        "source_status": [
            {"source": "crt.sh / Cert Spotter", "role": "CT discovery (crt.sh, Cert Spotter)", "status": "answered"},
            {"source": "Mnemonic", "role": "passive DNS (Mnemonic)", "status": "failed"},
            {"source": "RIPEstat", "role": "ASN and routing context", "status": "answered",
             "note": "AS4200000000, Example Networks Incorporated, prefix 2001:db8::/32, 5,912 announced prefixes"},
        ],
        "summary_line": "50 hosts discovered.", "severity_counts": {"critical": 1, "high": 1},
        "findings": findings, "hosts": hosts, "posture": {"spf": True, "dmarc": False},
        "references_note": "", "methodology": "m", "attribution": ["Source: RIPEstat (RIPE NCC)."],
    }


def _hunt_payload():
    cands = []
    for i in range(40):
        cands.append({
            "domain": f"secure-login-verification-portal-{i}.example-brand-lookalike.example",
            "source": ("dnstwist", "urlscan", "certificate")[i % 3],
            "verdict": ("likely phishing", "brand abuse", "brand-referencing", "suspicious", "unrelated")[i % 5],
            "score": 100 - i, "registered": "2026-12-01", "age_days": 10,
            "ct_first_seen": "2026-12-02", "urlscan_first_seen": "2026-12-03",
            "evidence": ["credential form", "hosted on 2001:0db8:0000:0000:0000:ff00:0042:8329",
                         "AS4200000000", "favicon match", "https://login.example-brand-lookalike.example/x/y"],
            "urlscan_result": "https://urlscan.example/result/0123456789abcdef0123456789abcdef/",
            "campaign_id": 1 if i < 6 else None,
        })
    camp = {"theme": "login", "count": 6, "window": {"first": "2026-12-01", "last": "2026-12-03"},
            "corroboration": ["same registrar"], "registrars": ["Example Registrar International LLC"],
            "tlds": ["example"], "abuse": "abuse@registrar.example",
            "member_rows": [{"domain": c["domain"], "registrar": "Example Registrar International LLC",
                             "reg_date": "2026-12-01", "ns": "ns1.very-long-nameserver-host.example.net"}
                            for c in cands[:6]],
            "registrar_groups": [{"registrar": "Example Registrar International LLC",
                                  "abuse": "abuse-reports@registrar-with-long-name.example",
                                  "domains": [c["domain"] for c in cands[:6]]}],
            "outliers_related": [{"domain": cands[7]["domain"], "registrar": "Other Registrar",
                                  "reg_date": "2026-11-01"}]}
    return {
        "kind": "hunt", "title": "examplebrand", "generated_ts": 1765400000, "mode": "public",
        "legit_domain": "example.com", "source_status": [], "summary_line": "s",
        "severity_counts": {"likely phishing": 3},
        "pipeline": {"discovered": 1200, "considered": 500, "resolved": 120},
        "campaigns": [camp], "related_groups": [], "candidates": cands,
        "methodology": "m", "attribution": [],
    }


def test_attack_surface_pdf_never_splits_a_value(tmp_path, monkeypatch):
    tables, pages = _render(_asm_payload(), tmp_path, monkeypatch)
    assert tables, "no table was recorded"
    _split_values.checked = 0
    bad = _split_values(tables)
    assert _split_values.checked > 500, "the checker read almost no cells"
    assert bad == [], f"{len(bad)} values split, first: {bad[:3]}"
    assert pages <= 14, pages


def test_phishing_hunt_pdf_never_splits_a_value(tmp_path, monkeypatch):
    tables, pages = _render(_hunt_payload(), tmp_path, monkeypatch)
    bad = _split_values(tables)
    assert bad == [], f"{len(bad)} values split, first: {bad[:3]}"
    assert pages <= 14, pages


def test_the_server_names_and_addresses_from_the_live_report_stay_whole(tmp_path, monkeypatch):
    payload = _asm_payload(3)
    payload["hosts"] = [{"host": "www.example.com", "kind": "cdn", "cdn": "cloudflare",
                         "resolved_ips": ["2001:db8:3037::6815:40ad", "2001:db8:3031::ac43:bb32",
                                          "192.0.2.50", "198.51.100.25"],
                         "server": "cloudflare", "tls": {"issuer": "Google Trust Services"}}]
    tables, _ = _render(payload, tmp_path, monkeypatch)
    assert _split_values(tables) == []


@pytest.mark.parametrize("tok,breakable", [
    ("cloudflare", False), ("2001:0db8:85a3:0000:0000:8a2e:0370:7334", False), ("198.51.100.25", False),
    ("2001:db8::/32", False), ("AS4200000000,", False), ("2026-12-01", False),
    ("https://www.example.com/x", True), ("svc1.region-1.long-subdomain-name.example.com", True),
])
def test_the_helper_and_the_test_agree_on_what_may_wrap(tok, breakable):
    assert _breakable(tok) is breakable
    if hasattr(R, "breakable_token"):
        assert R.breakable_token(tok) is breakable
