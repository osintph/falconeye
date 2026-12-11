"""v3.42.2: the Route Map PDF hop table never splits a value in the middle.

Up to v3.42.1 the columns had fixed widths, and on the live report "AS16276"
printed as "AS162 / 76", "15.235.184.1" as "15.235.184. / 1" and "140.6 ms" as
"140.6 / ms". The widths now come from the content (feFitColumns in app.js).

The real table code from app.js (FE_PDF, fePdfNew, feTable, feFitColumns,
rmPdfHopTable) runs under Node with the vendored jsPDF, on a 17-hop trace with
IPv6 addresses (up to the 39-character full form), five-digit and 32-bit AS
numbers, 100% loss and long hostnames. Every call jsPDF makes to wrap a cell is
recorded, and:
  - Hop, IP, RTT, Loss and ASN cells come back as exactly one line;
  - Location, Source and Notes cells break only at spaces (no word is cut);
  - Hostname may wrap anywhere, as the brief allows;
  - every column fits the page, and an IPv4-only 16-hop table keeps the 9 pt
    size, fits one page and no row is taller than three lines.
Skipped where Node is not installed.
"""
import json
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
APP_JS = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")
JSPDF = ROOT / "app" / "static" / "lib" / "jspdf.umd.min.js"

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")

KINDS = ["nowrap", "nowrap", "any", "nowrap", "nowrap", "words", "words", "nowrap", "words"]


def _block(start_marker: str) -> str:
    """A top-level declaration from app.js, up to its closing brace at column 0."""
    start = APP_JS.index(start_marker)
    end = APP_JS.index("\n}", start)
    if start_marker.startswith("const FE_PDF ="):
        end = APP_JS.index("\n};", start) + 1
    return APP_JS[start:end + 2]


def _harness() -> str:
    parts = [
        _block("const FE_PDF = {"),
        _block("function _c(doc, rgb)") if "function _c(doc, rgb) {\n" in APP_JS else
        APP_JS[APP_JS.index("function _c(doc, rgb)"):APP_JS.index("\n", APP_JS.index("function _c(doc, rgb)"))],
        _block("function feSan("),
        _block("function fePdfNew()"),
        _block("function feEnsure(st, h)"),
        _block("function feTable(st, cols, rows, opts)"),
        APP_JS[APP_JS.index("const FE_FIT_PAD"):APP_JS.index("\n", APP_JS.index("const FE_FIT_PAD"))],
        _block("function feBreakable(tok)"),
        _block("function feFitColumns(st, cols, rows, opts)"),
        _block("function rmPdfHopTable(st, data)"),
    ]
    return "\n".join(parts)


def _render(hops):
    # The harness runs inside a function: a top-level `const window` would sit in
    # the global lexical scope, where jsPDF's own module code would hit it.
    script = f"""
const jspdfLib = require({json.dumps(str(JSPDF))});
(function () {{
const window = {{ jspdf: jspdfLib }};
{_harness()}
const st = fePdfNew();
const calls = [];
const split = st.doc.splitTextToSize.bind(st.doc);
st.doc.splitTextToSize = (text, w) => {{ const out = split(text, w); calls.push([String(text), out, w]); return out; }};
const y0 = st.y;
const fit = rmPdfHopTable(st, {{ hops: {json.dumps(hops)} }});
console.log(JSON.stringify({{ calls, size: fit.size, widths: fit.cols.map(c => c.width),
  contentW: st.contentW, height: st.y - y0, pages: st.doc.getNumberOfPages() }}));
}})();
"""
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout)


def _hop(n, address, **kw):
    h = {"hop": n, "address": address, "hostname": kw.get("hostname"), "min_rtt_ms": kw.get("rtt", 140.6),
         "loss_pct": kw.get("loss", 0), "place": kw.get("place", "Frankfurt am Main, HE, DE"),
         "source": kw.get("source", "ip-db"), "ip_provider": kw.get("provider", "dbip"),
         "asn": kw.get("asn", 16276), "annotations": kw.get("annotations", [])}
    return h


IPV6_TRACE = [
    _hop(1, "2001:0db8:85a3:0000:0000:8a2e:0370:7334", hostname="gw.example.net", rtt=0.4, asn=None,
         source="local", provider=None, place=None, annotations=["local / ISP internal"]),
    _hop(2, "2a02:26f0:fe::5c7a:9e5c", hostname="ae-12-3002.edge-frankfurt-very-long-name.core.example-carrier.net"),
    _hop(3, "2001:7f8:1::a500:6939:1", hostname="decix-fra.he.net", asn=6939, source="hoiho", provider=None),
    _hop(4, "2620:0:2d0:200::7", asn=4200000000, place="Wattrelos, FR", provider="ripestat"),
    _hop(5, None, hostname=None, rtt=None, loss=100, source="unresolved", provider=None, place=None, asn=None,
         annotations=["no reply"]),
] + [
    _hop(n, f"2001:db8:{n:x}:ffff:ffff:ffff:ffff:{n:x}", hostname=f"be{n}.par-th2-sbb1-nc5.fr.eu",
         rtt=100 + n * 3.3, source="site-code", provider=None, place="Paris, FR",
         annotations=["asymmetric return path", "ICMP rate limited"] if n % 4 == 0 else [])
    for n in range(6, 18)
]

IPV4_16 = [
    _hop(n, f"{80 + n}.{95 + n}.{150 + n}.{200 + n}", hostname=(f"ae{n}-2029.fra40.core-backbone.com" if n % 2 else None),
         rtt=0.2 + n * 10.7, source=("hoiho" if n % 3 == 0 else "ip-db"), provider=(None if n % 3 == 0 else "dbip"),
         place=("Lappersdorf, DE" if n % 2 else "Frankfurt am Main, HE, DE"), asn=201011)
    for n in range(1, 17)
]


def _check(result, hops):
    calls = result["calls"]
    assert len(calls) == len(hops) * 9, "feTable no longer wraps each cell once; update the test"
    for i, (text, lines, _w) in enumerate(calls):
        kind = KINDS[i % 9]
        cell = f"hop {hops[i // 9]['hop']} column {i % 9}: {text!r} -> {lines!r}"
        if kind == "nowrap":
            assert lines == [text], cell
        elif kind == "words":
            assert " ".join(lines).split() == text.split(), cell
            for ln in lines:
                assert all(w in text.split() for w in ln.split()), cell
    assert abs(sum(result["widths"]) - result["contentW"]) < 0.01
    assert min(result["widths"]) > 0


def test_ipv6_trace_no_value_is_split_mid_token():
    result = _render(IPV6_TRACE)
    _check(result, IPV6_TRACE)
    assert result["size"] >= 6


def test_ipv4_16_hops_keeps_the_9pt_size_on_one_page():
    result = _render(IPV4_16)
    _check(result, IPV4_16)
    assert result["size"] == 9
    assert result["pages"] == 1, "a 16-hop table must fit one page"
    # a row grows only where a hostname, a place or a source tag wraps; three
    # lines at most for these 33-character hostnames
    for row in range(16):
        assert max(len(c[1]) for c in result["calls"][row * 9:(row + 1) * 9]) <= 3


def test_the_live_v3_42_1_values_that_broke_stay_whole():
    hops = [_hop(1, "15.235.184.1", hostname="_gateway", rtt=0.2, asn=16276),
            _hop(10, "103.5.15.30", hostname="mrs-mrs1-sbb1-8k.fr.eu", rtt=140.6, asn=16276,
                 source="site-code", provider=None, place="Marseille, FR"),
            _hop(14, "10.73.240.0", rtt=150.8, asn=None, source="local", provider=None,
                 place="local / ISP internal", annotations=["local / ISP internal"])]
    result = _render(hops)
    _check(result, hops)
    flat = {c[0]: c[1] for c in result["calls"]}
    assert flat["AS16276"] == ["AS16276"] and flat["15.235.184.1"] == ["15.235.184.1"]
    assert flat["140.6 ms"] == ["140.6 ms"]
