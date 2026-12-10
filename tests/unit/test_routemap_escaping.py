"""Every value the Route Map shows from the network or a database file reaches
the page as text, never as markup (v3.42.0).

FalconEye has shipped XSS fixes before, so the new Route Map fields (AS
organisation, DB-IP range, place, country, the engine's reasons, every
candidate's why and hostname, the loss and anycast sentences) are checked
two ways:

  statically   the new renderers (route summary, RTT chart, hop details) never
               assign innerHTML or insertAdjacentHTML, and every interpolation
               of a new field into the hop table's HTML goes through
               escapeHtml or escapeAttr or Number();
  at runtime   the real renderer code from app.js runs under Node against a
               minimal DOM that records every write, fed hostile values: no
               write may be markup, and each value must come back verbatim as
               text. Skipped where Node is not installed.

The PNG and the PDF carry the DB-IP and GeoNames credits as one fixed constant
(RM_DBIP_CREDIT), never a value from the response.
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

APP_JS = (pathlib.Path(__file__).resolve().parents[2] / "app" / "static" / "app.js").read_text(encoding="utf-8")

START = "/* ---- route summary, RTT chart, hop details (v3.42.0)"
END = "/* ---- export ----"
NEW_FIELDS = ("as_org", "as_network", "asn", "ip_provider", "place", "reason", "why",
              "anycast", "countries", "as_path", "loss", "attribution", "hostname")
HOSTILE = ["<script>alert(1)</script>", "\" onmouseover=\"alert(1)\" x=\"",
           "javascript:alert(1)", "<img src=x onerror=alert(1)>\n\r", "B" * 10000]


def _block() -> str:
    start = APP_JS.index(START)
    return APP_JS[start:APP_JS.index(END, start)]


def test_the_new_renderers_never_write_markup():
    block = _block()
    assert "function rmRenderSummary" in block and "function rmRenderHopDetail" in block
    assert ".innerHTML" not in block, "a v3.42.0 renderer assigns innerHTML; build nodes and set textContent"
    assert "insertAdjacentHTML" not in block and "outerHTML" not in block
    assert ".html(" not in block, "d3 .html() parses markup; use .text()"


def _table_template() -> str:
    start = APP_JS.index("RM('rm-table').innerHTML = data.hops.map(")
    return APP_JS[start:APP_JS.index(").join('');", start)]


def test_every_new_field_in_the_hop_table_is_escaped():
    template = _table_template()
    exprs = re.findall(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}", template)
    assert exprs, "the table template moved; update this test"
    for expr in exprs:
        for field in NEW_FIELDS:
            if re.search(rf"\bh\.{field}\b", expr) is None:
                continue
            raw = re.sub(r"(escapeHtml|escapeAttr|Number)\([^()]*(\([^()]*\))*[^()]*\)", "", expr)
            # What is left may test the field (a ternary condition or a
            # comparison), never print it: `h.x || ''` prints h.x.
            printed = re.search(rf"\bh\.{field}\b(?!\s*(===|!==|\?))", raw)
            assert not printed, f"h.{field} reaches the table's HTML unescaped in: ${{{expr}}}"


def test_the_credits_in_the_png_and_pdf_are_fixed_text():
    assert re.search(r"const RM_DBIP_CREDIT = 'IP Geolocation by DB-IP \(https://db-ip\.com\), CC BY 4\.0\. "
                     r"Includes data from GeoNames \(https://www\.geonames\.org\), CC BY 3\.0\.';", APP_JS)
    png = APP_JS[APP_JS.index("async function rmRenderExportSvg"):APP_JS.index("function rmSvgToPng")]
    assert "RM_DBIP_CREDIT" in png and "data.attribution[" not in png
    pdf = APP_JS[APP_JS.index("async function rmExportPdf"):APP_JS.index("async function initRouteMap")]
    assert "RM_DBIP_CREDIT" in pdf and "data.attribution[" not in pdf


# ------------------------------------------------------------ at runtime ---

HARNESS = r"""
const writes = [];
class El {
  constructor(tag) { this.tag = tag; this.children = []; this._text = ''; this.className = '';
    this.style = {}; this.title = ''; this.dataset = {};
    this.classList = { toggle: () => {}, add: () => {}, remove: () => {} }; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  set innerHTML(v) { writes.push(['innerHTML', String(v)]); }
  append(...k) { k.forEach(c => this.children.push(typeof c === 'string' ? { textContent: c } : c)); }
  replaceChildren(...k) { this.children = []; this.append(...k); }
  setAttribute(k, v) { if (/^on/i.test(k) || k === 'href' || k === 'src') writes.push(['attr', k + '=' + v]); }
}
const document = { createElement: t => new El(t), createTextNode: t => ({ textContent: String(t) }),
                   querySelectorAll: () => [] };
const ids = {};
function RM(id) { return ids[id] || (ids[id] = new El('div')); }
const navigator = { clipboard: { writeText: async () => {} } };
var _rmLast = null;
function rmDrawMap() {}
BLOCK
const v = HOSTILE;
const hops = v.map((s, i) => ({ hop: i + 1, addresses: [s], hostnames: [s], place: s, source: 'ip-db',
  ip_provider: 'dbip', lat: 1, lon: 2, min_rtt_ms: 10, distance_km: 100, rtt_floor_ms: 1, rtt_budget_km: 900,
  reason: s, asn: 64500, as_org: s, as_network: s,
  candidates: [{ source: 'hoiho', hostname: s, accepted: false, why: s }] }));
const data = { hops, as_path: v.map(s => ({ asn: 64500, org: s, hops: [1, 2] })),
  countries: v.map(s => ({ cc: s, hops: [1], country_only: true })), loss: { text: v[0] }, anycast: v[1],
  databases: { city: v[2], asn: v[3] }, attribution: v };
rmRenderSummary(data);
const seen = [];
for (let i = 0; i < hops.length; i++) { _rmSelected = i + 1; rmRenderHopDetail(data); seen.push(RM('rm-hop-detail').textContent); }
const text = Object.values(ids).map(e => e.textContent).join('\n') + seen.join('\n') + rmHopText(hops[0], data);
console.log(JSON.stringify({ writes, text }));
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
def test_hostile_values_render_as_text_under_node(tmp_path):
    script = HARNESS.replace("BLOCK", _block()).replace("HOSTILE", json.dumps(HOSTILE))
    path = tmp_path / "harness.js"
    path.write_text(script, encoding="utf-8")
    out = subprocess.run(["node", str(path)], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    result = json.loads(out.stdout.strip().splitlines()[-1])
    assert result["writes"] == [], f"markup or a URL attribute was written: {result['writes'][:3]}"
    for value in HOSTILE:
        assert value[:200] in result["text"], "a hostile value did not come back verbatim as text"
