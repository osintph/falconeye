"""v3.42.1: Route Map wording and Case File pins on the v3.42.0 cards.

* The legend and the result header count with the right noun: "1 marker",
  "2 markers", "1 hop" (the legend said "1 markers").
* Every result card of the tab keeps its "Pin to case" control, including the
  RTT card and the hop details card. Case File (casefile.js) adds a pin row to
  each direct child of #rm-result that is a rounded card, once, when the
  container's children change; a renderer that empties the card itself would
  remove the row for good (the hop details card did, in v3.42.0). So no
  renderer may own a card element: each card wraps the element its renderer
  fills, and each card has a heading the pin can name.
"""
import pathlib
import re
import shutil
import subprocess
from html.parser import HTMLParser

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
APP_JS = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")
INDEX = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")


def _function(name: str) -> str:
    start = APP_JS.index(f"function {name}(")
    depth, i = 0, APP_JS.index("{", start)
    while True:
        depth += {"{": 1, "}": -1}.get(APP_JS[i], 0)
        if depth == 0:
            return APP_JS[start:i + 1]
        i += 1


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_counts_use_the_singular_only_for_one():
    js = _function("rmCount") + """
    console.log(JSON.stringify([0, 1, 2, 16].map(n => [rmCount(n, 'marker'), rmCount(n, 'hop')])));"""
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout
    assert out.strip() == ('[["0 markers","0 hops"],["1 marker","1 hop"],'
                           '["2 markers","2 hops"],["16 markers","16 hops"]]')


def test_no_count_is_written_with_a_fixed_plural():
    legend = _function("rmLegendHtml")
    assert "markers," not in legend and "} hops" not in legend
    assert not re.search(r"\$\{[^}]*\.length\} (hops|markers)\b", APP_JS), \
        "a Route Map count is printed with a fixed plural; use rmCount"


def _result_block() -> str:  # the tab's result markup
    start = INDEX.index('<div id="rm-result"')
    return INDEX[start:INDEX.index('id="rm-ruleset"', start)]


def _ids_filled_by_renderers() -> set[str]:
    """Element ids whose children a renderer replaces wholesale."""
    ids = set()
    for m in re.finditer(r"(?:const|let)\s+(\w+)\s*=\s*RM\('([\w-]+)'\)", APP_JS):
        var, el = m.groups()
        tail = APP_JS[m.end():m.end() + 3000]
        if re.search(rf"\b{var}\.(replaceChildren\(|innerHTML\s*=|textContent\s*=)", tail):
            ids.add(el)
    for m in re.finditer(r"RM\('([\w-]+)'\)\.(?:replaceChildren\(|innerHTML\s*=)", APP_JS):
        ids.add(m.group(1))
    return ids


class _Children(HTMLParser):
    """The direct children of #rm-result casefile.js may pin: [(id, class)]."""
    VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "line", "link", "meta",
            "path", "circle", "rect", "source", "track", "wbr"}

    def __init__(self):
        super().__init__()
        self.depth = None   # depth inside #rm-result, None outside it
        self.children = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if self.depth is None:
            if a.get("id") == "rm-result":
                self.depth = 0
            return
        if self.depth == 0:
            if "data-fe-no-pin" not in a:
                self.children.append((a.get("id"), a.get("class") or ""))
        if tag not in self.VOID:
            self.depth += 1

    def handle_startendtag(self, tag, attrs):
        if self.depth == 0:
            a = dict(attrs)
            self.children.append((a.get("id"), a.get("class") or ""))

    def handle_endtag(self, tag):
        if self.depth is None or tag in self.VOID:
            return
        if self.depth == 0:
            self.depth = None
        else:
            self.depth -= 1


def test_no_card_casefile_decorates_is_emptied_by_its_renderer():
    """The cards casefile.js decorates (rounded direct children of #rm-result)
    must not be the element a renderer empties."""
    parser = _Children()
    parser.feed(INDEX)
    cards = [(i, c) for i, c in parser.children
             if re.search(r"\brounded\b", c) and re.search(r"bg-gray-900|border", c)]
    assert len(cards) >= 4, f"expected the header, RTT, hop details and table cards: {parser.children}"
    filled = _ids_filled_by_renderers()
    assert "rm-hop-detail" in filled and "rm-rtt" in filled, "renderer scan found nothing; update the test"
    emptied = [i for i, _ in cards if i in filled]
    assert emptied == [], f"these cards are emptied by their renderer, losing Pin to case: {emptied}"


def test_casefile_honours_the_opt_out_for_notices():
    casefile = (ROOT / "app" / "static" / "casefile.js").read_text(encoding="utf-8")
    assert "card.hasAttribute('data-fe-no-pin')) continue" in casefile
    assert re.search(r'id="rm-db-note" data-fe-no-pin', INDEX)


def test_the_rtt_and_hop_cards_have_a_heading_for_the_pin():
    block = _result_block()
    rtt = block[block.index("RTT per hop and the physics floor") - 200:]
    assert re.search(r"<h3[^>]*>RTT per hop and the physics floor</h3>", rtt[:400])
    assert "rmEl('h4', " in _function("rmRenderHopDetail")
