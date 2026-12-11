"""v3.42.2: a hop number on the map is never partly covered by a marker.

The v3.42.1 PNG of a server trace to proof.ovh.net showed a stray "-" beside
the Roubaix cluster: the single Paris marker's number sat above right of it,
where the cluster badge was drawn next and covered all but a sliver. Labels are
now drawn after every marker, each at the first of four spots beside its marker
that touches no marker, and left out when there is none.

The real rmPaintRoute (shared by the screen and the PNG export) runs under Node
with a recording stand-in for d3 and an identity projection, on the layout of
that trace (origin, Marseille, Paris, then Roubaix and Wattrelos clustered just
above right of Paris), at the screen scale and the export scale.
Skipped where Node is not installed.
"""
import json
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
APP_JS = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")


def _decl(marker: str) -> str:
    start = APP_JS.index(marker)
    if marker.startswith("const "):
        return APP_JS[start:APP_JS.index(";", start) + 1]
    return APP_JS[start:APP_JS.index("\n}", start) + 2]


def _paint(points, scale):
    funcs = [_decl("const RM_SRC_COLOR = "), _decl("const RM_CLUSTER_PX = "),
             _decl("function rmClusterOnScreen("), _decl("function rmPaintRoute(")]
    if "function rmLabelSpot(" in APP_JS:
        funcs.append(_decl("function rmLabelSpot("))
    script = """
const log = [];
function el(tag) {
  const e = { tag, attrs: {}, text_: null };
  e.append = t => { const c = el(t); log.push(c); return c; };
  e.attr = (k, v) => { e.attrs[k] = v; return e; };
  e.datum = () => e; e.style = () => e; e.on = () => e;
  e.text = v => { e.text_ = v; return e; };
  return e;
}
const d3 = { geoPath: () => () => '', select: () => el('div') };
function escapeHtml(s) { return String(s); }
%s
const base = { root: el('g'), projection: ([lon, lat]) => [lon, lat], el: null };
rmPaintRoute(base, {}, %s, { static: true, scale: %s });
console.log(JSON.stringify(log.filter(e => e.tag === 'circle' || e.tag === 'text')
  .map(e => ({ tag: e.tag, x: e.attrs.x ?? e.attrs.cx, y: e.attrs.y ?? e.attrs.cy, r: e.attrs.r,
               anchor: e.attrs['text-anchor'], size: parseFloat(e.attrs['font-size']), text: e.text_ }))));
""" % ("\n".join(funcs), json.dumps(points), scale)
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout)


def _points(k):
    def p(x, y, hop, source="site-code", origin=False):
        return {"lon": x * k, "lat": y * k, "source": source, "place": "x", "hops": [{"hop": hop}],
                "isOrigin": origin}
    return [p(600, 400, 0, "origin", True), p(250, 130, 10), p(300, 100, 11),
            p(312, 88, 12), p(313, 87, 17, "ip-db")]


def _box(t):
    w = len(t["text"]) * t["size"] * 0.6
    x0 = t["x"] if t["anchor"] == "start" else (t["x"] - w if t["anchor"] == "end" else t["x"] - w / 2)
    return x0, t["y"] - t["size"] * 0.8, x0 + w, t["y"] + t["size"] * 0.25


def _touches(box, c):
    x0, y0, x1, y1 = box
    nx, ny = max(x0, min(c["x"], x1)), max(y0, min(c["y"], y1))
    return (nx - c["x"]) ** 2 + (ny - c["y"]) ** 2 < c["r"] ** 2


@pytest.mark.parametrize("scale", [1, 2])
def test_no_hop_label_sits_under_a_marker(scale):
    els = _paint(_points(scale), scale)
    circles = [e for e in els if e["tag"] == "circle"]
    texts = [e for e in els if e["tag"] == "text"]
    assert len(circles) == 4, "origin, Marseille, Paris and the Roubaix cluster"
    last_circle = max(i for i, e in enumerate(els) if e["tag"] == "circle")
    first_text = min(i for i, e in enumerate(els) if e["tag"] == "text")
    assert first_text > last_circle, "a label drawn before a marker can be covered by it"
    for t in texts:
        if t["anchor"] == "middle":      # a cluster's count, inside its own badge
            continue
        own = min(circles, key=lambda c: (c["x"] - t["x"]) ** 2 + (c["y"] - t["y"]) ** 2)
        for c in circles:
            if c is own and not _touches(_box(t), c):
                continue
            assert not _touches(_box(t), c), f"label {t['text']!r} at {t['x']},{t['y']} touches a marker"
    # Paris (marker 2) keeps its number, moved off the cluster badge
    assert "2" in [t["text"] for t in texts]


def test_a_label_with_no_free_spot_is_left_out():
    """Four markers boxed in on every side: the middle one's number is dropped."""
    k = 1
    pts = [{"lon": 0, "lat": 0, "source": "origin", "place": "x", "hops": [], "isOrigin": True}]
    for hop, (x, y) in enumerate([(300, 300), (316, 292), (316, 309), (284, 292), (284, 309)], start=1):
        pts.append({"lon": x * k, "lat": y * k, "source": "ip-db", "place": "x", "hops": [{"hop": hop}],
                    "isOrigin": False})
    els = _paint(pts, 1)
    texts = [e["text"] for e in els if e["tag"] == "text"]
    assert "1" not in texts
