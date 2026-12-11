"""v3.42.3: no table in a browser-made PDF breaks a value inside itself.

Every browser PDF with a table goes through feTable (app.js), which since
v3.42.3 sizes the columns from their content (feFitColumns) whenever a column
gives a kind instead of a fixed width. Each generator runs as shipped under Node
with the vendored jsPDF (tests/unit/jsharness.py), on a worst-case fixture:
  - IP Reputation: a full-length IPv6 address, 40 ports with long service names;
  - Route Map: 17 hops of full-length IPv6 addresses (the hop table);
  - Counterparty Check: identity strings and long source URLs;
  - Case File: 60 pins with full-length IPv6 addresses, AS numbers, 64-character
    SHA-256 values and long queries;
  - Attack Surface (downloadAsmPdf, which the page no longer calls; the tab's
    PDF is made on the server): 50 hosts with several IPv6 addresses each.
Every cell jsPDF wraps is recorded, and each protected token (anything but a
URL or a dotted hostname) must come back whole on one line. Also: no feTable
call in the code base passes a fixed column width. Skipped without Node.
Documentation addresses and example domains only.
"""
import ipaddress
import json
import pathlib
import re
import shutil

import pytest

from tests.unit import jsharness as H

ROOT = pathlib.Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")

V6 = "2001:0db8:85a3:0000:0000:8a2e:{:04x}:{:04x}"
SHA = "0123456789abcdef" * 4


def _breakable(tok):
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


def _split_values(split):
    bad, checked = [], 0
    for text, lines in split:
        for src in text.split("\n"):
            for tok in src.split():
                if _breakable(tok):
                    continue
                core = tok.strip("()[]{},;'\"")
                if not core:
                    continue
                checked += 1
                if not any(core in ln for ln in lines):
                    bad.append((core, lines))
    return bad, checked


def _check(result, min_checked):
    assert result["saved"], "the generator did not produce a PDF"
    bad, checked = _split_values(result["split"])
    assert checked >= min_checked, f"only {checked} values were checked"
    assert bad == [], f"{len(bad)} values split, first: {bad[:3]}"
    return result["saved"][0]["pages"]


def test_ip_reputation_ports_table():
    ports = [{"port": p, "service": f"very-long-service-name-{p} (vendor appliance)",
              "sources": ["Shodan InternetDB", "Censys"]} for p in range(1, 41)]
    data = {"ip": V6.format(1, 1), "reputation": {"sources": {}, "ports": {"ports": ports}},
            "ripestat": {"asn": 4200000000, "asn_holder": "Example Networks", "prefix": "2001:db8::/32"},
            "reverse_dns": ["host.example.com"]}
    pages = _check(H.run(["downloadIpReportPdf"], "downloadIpReportPdf(%s);" % json.dumps(data)), 100)
    assert pages <= 4


def test_route_map_hop_table():
    hops = [{"hop": n, "address": V6.format(n, n), "hostname": f"be{n}.par-th2-sbb1-nc5.fr.example",
             "min_rtt_ms": 100 + n * 3.3, "loss_pct": 0, "place": "Frankfurt am Main, HE, DE",
             "source": "ip-db", "ip_provider": "ripestat", "asn": 4200000000,
             "annotations": ["asymmetric return path"]} for n in range(1, 18)]
    call = "const st = fePdfNew(); rmPdfHopTable(st, %s); st.doc.save('r.pdf');" % json.dumps({"hops": hops})
    _check(H.run(["rmPdfHopTable"], call), 100)


def test_counterparty_identity_table():
    items = [{"type": t, "value": v, "source": "https://www.example.com/about/company/legal-imprint/page"}
             for t, v in (("company_number", "SC123456"), ("vat", "GB123456789"),
                          ("email", "accounts-payable@example.com"), ("phone", "+44 20 7946 0000"))] * 5
    d = {"domain": "example.com", "verdict": "Consistent", "sentences": [], "responded": 5, "queried": 6,
         "sources": [], "checked_at": "2026-12-11T01:00:00Z",
         "cards": {"identity": {"items": items}, "website": {"ip": V6.format(2, 2), "asn": 4200000000}}}
    _check(H.run(["cpPdf"], "cpPdf(%s);" % json.dumps(d)), 40)


def test_case_file_report_tables():
    pins = []
    for i in range(60):
        ip = V6.format(i, i)
        pins.append({"id": f"P{i + 1}", "tab": "ip", "tab_label": "IP Reputation", "card": "",
                     "query": ip, "request": {"ip": ip},
                     "response": {"ip": ip, "asn": 4200000000, "domain": f"svc{i}.example.com"},
                     "sources": ["Shodan InternetDB"], "received_at": "2026-12-11T01:00:00Z",
                     "pinned_at": "2026-12-11T01:02:03Z", "app_version": "3.42.3", "version": 1,
                     "sha256": SHA, "size_bytes": 100})
    c = {"name": "Example case", "created": "2026-12-11T00:00:00Z", "notes": "", "pins": pins}
    pages = _check(H.run(["feReportPdf"], "feReportPdf(%s);" % json.dumps(c)), 200)
    assert pages <= 12


def test_browser_attack_surface_tables():
    hosts = [{"host": f"svc{i}.region-{i % 7}.long-subdomain-name.example.com", "kind": "own",
              "resolved_ips": [V6.format(i, 1), V6.format(i, 2), f"192.0.2.{i}"],
              "ports": [22, 80, 443, 8443], "server": ("cloudflare", "Microsoft-Azure-Application-Gateway/v2")[i % 2]}
             for i in range(50)]
    data = {"domain": "example.com", "summary": {}, "hosts": hosts,
            "findings": [{"severity": "high", "host": hosts[0]["host"], "title": "Open service",
                          "detail": "cloudflare on " + V6.format(9, 9)}]}
    _check(H.run(["downloadAsmPdf"], "downloadAsmPdf(%s);" % json.dumps(data)), 300)


def test_no_fetable_call_passes_a_fixed_width():
    offenders = []
    for f in H.SOURCES:
        src = f.read_text(encoding="utf-8")
        for m in re.finditer(r"feTable\(st,", src):
            seg = src[m.start():m.start() + 600]
            seg = seg[:seg.find("]")] if "]" in seg else seg
            if re.search(r"\bwidth\s*:", seg):
                offenders.append(f"{f.name}:{src[:m.start()].count(chr(10)) + 1}")
    assert offenders == [], "give feTable column kinds, not widths: " + ", ".join(offenders)
